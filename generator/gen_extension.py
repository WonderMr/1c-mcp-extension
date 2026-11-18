"""Generate the MCPToolkit configuration extension from the 1C MCP Toolkit data processor.

The toolkit (github.com/WonderMr/1c-mcp-toolkit, a git submodule in toolkit/) is an external data processor
that runs an MCP server inside a 1C client. This script turns its XML dump into a configuration extension:

- the processing becomes DataProcessor.mcp_MCPToolkit (forms, templates, modules);
- native components are packed into ZIP bundles with MANIFEST.XML, one template per component for all OSes;
- the extension adds access roles mcp_Чтение / mcp_Запись / mcp_Администратор and the data masking role
  mcp_МаскированиеДанных, a server-side policy (mcp_Политика), a sandbox for execute_code (mcp_Песочница),
  start at login (ManagedApplicationModule, mcp_Клиент), instructions for AI agents and an admin settings form.

Toolkit code is changed by exact text patches with an expected number of matches (PATCHES). If the toolkit
changes so that an anchor is gone, generation stops instead of producing an extension without a policy hook.

Usage:
    python generator/gen_extension.py [--base-config <configuration dump>] [--components <dir>]
        [--version 2026.11.04.1530] [--out build/src]

Base configuration. An extension adopts the main language of the configuration, and the adopted language
stores the UUID of that language object; the interface compatibility mode must match too. These differ between
configurations, so a .cfe is built for a base: --base-config <XML dump of the configuration> reads them from
the dump (Configuration.xml and Languages/). Without it the extension gets a placeholder language UUID and
TaxiEnableVersion8_2: Designer then offers to fix the language when the .cfe is loaded. --base-language and
--interface-compat override the values.

--components: native binaries, <dir>/<Component>/<platform file>, platform file one of
windows-i386.dll, windows-x86_64.dll, linux-i386.so, linux-x86_64.so, linux-ARM64.so, macos-x86_64.dylib
(macOS: universal x86_64+arm64 dylib; the 1C client on Apple Silicon is x86_64 under Rosetta). The CI workflow
builds all of them; ScreenCapture exists for Windows and macOS only (COMPONENT_OSES). Without --components only
the Windows binaries from the toolkit templates go into the bundles. The platforms of every bundle also go into
mcp_Клиент.ПлатформыКомпонент: the client does not install a component that has no build for it.
"""
import argparse
import datetime
import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import uuid
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
OWN = os.path.join(HERE, "own")
REPO = os.path.abspath(os.path.join(HERE, ".."))

EXT_NAME = "MCPToolkit"
PREFIX = "mcp_"
DP_NAME = "mcp_MCPToolkit"
SOURCE_DP = "MCPToolkit"
PATH_MARKER = "mcp-extension"
# Ниже 8.3.10 нельзя: в режиме 8.3.8 расширению запрещены общие модули и роли (проверено Конфигуратором 8.5)
COMPATIBILITY = "Version8_3_10"
INTERFACE_COMPATIBILITY = "TaxiEnableVersion8_2"
UUID_NS = uuid.UUID("5d0f6a52-8c1e-4f3b-9a57-0e3c2b6d7a11")
MASKING_ROLE = "mcp_МаскированиеДанных"

ROLES = [
    ("mcp_Чтение", "MCP: чтение",
     "MCP при входе; execute_code в песочнице: безопасный режим и транзакция с откатом. Права на данные дают "
     "обычные роли пользователя"),
    ("mcp_Запись", "MCP: запись с подтверждением",
     "MCP при входе; без write=true код в песочнице, с write=true пользователь подтверждает вызов в окне 1С"),
    ("mcp_Администратор", "MCP: администратор",
     "Настройки MCP базы и автоподтверждение записи по политике. Право «Администрирование» даёт тот же режим"),
    (MASKING_ROLE, "MCP: маскирование данных",
     "Дополнительная роль: данные в ответах агенту всегда маскируются токенами, выключить нельзя. Доступа к MCP "
     "не даёт, выдаётся вместе с ролью чтения, записи или администратора"),
]

COMMON_MODULES = [
    # name, synonym, flags
    ("mcp_Политика", "MCP: политика", {"Server": True}),
    ("mcp_Песочница", "MCP: песочница только чтения", {"Server": True}),
    ("mcp_ПолитикаВызовСервера", "MCP: политика (вызов сервера)", {"Server": True, "ServerCall": True}),
    ("mcp_Клиент", "MCP: клиент", {"ClientManagedApplication": True}),
    ("mcp_КлиентГлобальный", "MCP: клиент (глобальный)", {"Global": True, "ClientManagedApplication": True}),
]

SETTINGS_FORM = "mcp_НастройкиMCP"
SUBSYSTEM = "mcp_MCP"

# BSP access management: in BSP configurations roles reach users only through access group profiles. These
# modules are adopted only when the base dump (--base-config) has the method; the bodies are in own/Adopted.
# Module, intercepted method, the module whose method must also be adopted (None: no dependency)
BSP_ADOPTED = [
    ("УправлениеДоступомПереопределяемый", "ПриЗаполненииПоставляемыхПрофилейГруппДоступа", None),
    # Without it BSP removes the MCP roles of the profiles from administrators (users with ПолныеПрава)
    ("УправлениеДоступомСлужебный", "ПриПодготовкеДополнительныхРолейАдминистратора",
     "УправлениеДоступомПереопределяемый"),
]
ADOPTED_MODULE_FLAGS = ["Global", "ClientManagedApplication", "Server", "ExternalConnection",
                        "ClientOrdinaryApplication", "ServerCall"]

# The «your access» label at the top of the server form (text: form_additions.bsl, mcp_НастроитьФормуПоРежиму)
ACCESS_LABEL = (
    '\t\t\t\t<LabelDecoration name="mcp_НадписьДоступ" id="9001">\n'
    "\t\t\t\t\t<AutoMaxWidth>false</AutoMaxWidth>\n"
    '\t\t\t\t\t<Title formatted="false">\n\t\t\t\t\t\t<v8:item>\n\t\t\t\t\t\t\t<v8:lang>ru</v8:lang>\n'
    "\t\t\t\t\t\t\t<v8:content>Ваш доступ к MCP</v8:content>\n\t\t\t\t\t\t</v8:item>\n\t\t\t\t\t</Title>\n"
    '\t\t\t\t\t<ContextMenu name="mcp_НадписьДоступКонтекстноеМеню" id="9002"/>\n'
    '\t\t\t\t\t<ExtendedTooltip name="mcp_НадписьДоступРасширеннаяПодсказка" id="9003"/>\n'
    "\t\t\t\t</LabelDecoration>\n")
FORM_XML_PATCHES = [
    dict(name="«your access» label on the server form",
         old='\t\t\t\t<LabelDecoration name="ПустаяНадпись" id="21">',
         new=ACCESS_LABEL + '\t\t\t\t<LabelDecoration name="ПустаяНадпись" id="21">', count=1),
]

# Policy fields of the admin form: attribute, title, kind. Names match mcp_Политика.ПолитикаПоУмолчанию.
SETTINGS_FIELDS = [
    ("Выключен", "Выключить MCP в этой базе (инструменты перестают выполняться сразу)", "bool"),
    ("ЭтоТестоваяБаза", "Это тестовая база (иначе агентам сообщается, что база продуктивная)", "bool"),
    ("ЗапускатьПриВходе", "Запускать MCP при входе пользователей с ролью MCP", "bool"),
    ("ПрописыватьВИИКлиенты", "Прописывать сервер в найденные ИИ-клиенты (Claude, Cursor, Codex и др.)", "bool"),
    ("ПисатьНавыкClaudeCode", "Записывать навык Claude Code с инструкциями (~/.claude/skills)", "bool"),
    ("ТокенОбязателен", "Требовать токен доступа (создаётся при первом запуске сервера)", "bool"),
    ("АнонимизацияОбязательна", "Анонимизация данных обязательна для всех, кроме администраторов", "bool"),
    ("АвтоподтверждениеЗаписиАдминистраторам", "Разрешить администраторам автоподтверждение записи", "bool"),
    ("АвтоподтверждениеНаПродуктивнойБазе", "Автоподтверждение и на продуктивной базе", "bool"),
    ("ВнешнийАдресАдминистраторам", "Разрешить администраторам слушать не только 127.0.0.1", "bool"),
    ("ДополнительныеИнструкции", "Дополнительные инструкции для агентов", "text"),
]

# Native components of the toolkit (templates of the processing). COMPONENT_OSES: components built only for some
# OSes (ScreenCapture captures a window with WinAPI or macOS CoreGraphics/ScreenCaptureKit; there is no Linux one).
COMPONENTS = ["MCPHttpTransport", "ToonConverter", "QueryLineageAnalyzer", "RegexHelper", "SyntaxHelpReader",
              "ScreenCapture"]
COMPONENT_OSES = {"ScreenCapture": {"Windows", "MacOS"}}
PLATFORM_FILES = {
    "windows-i386.dll": ("Windows", "i386"),
    "windows-x86_64.dll": ("Windows", "x86_64"),
    "linux-i386.so": ("Linux", "i386"),
    "linux-x86_64.so": ("Linux", "x86_64"),
    "linux-ARM64.so": ("Linux", "ARM64"),
    "macos-x86_64.dylib": ("MacOS", "x86_64"),
}
# The same platforms as values of the 1C system enumeration ТипПлатформы (mcp_Клиент.ПлатформыКомпонент)
PLATFORM_TYPES = {
    ("Windows", "i386"): "Windows_x86",
    ("Windows", "x86_64"): "Windows_x86_64",
    ("Linux", "i386"): "Linux_x86",
    ("Linux", "x86_64"): "Linux_x86_64",
    ("Linux", "ARM64"): "Linux_ARM64",
    ("MacOS", "x86_64"): "MacOS_x86_64",
}
PLATFORMS_MARKER = "    // @ПлатформыКомпонент\n"

# Text patches of the main form module (line endings normalized to \n). count: expected number of matches.
PATCHES = [
    dict(name="restart: no data processor file in an extension",
         old='РеквизитФормыВЗначение("Объект").ИспользуемоеИмяФайла',
         new='mcp_Политика.МаркерПутиОбработки()', count=2),
    dict(name="restart: skip the file check for the extension marker",
         old='\tЕсли НЕ ФайлОбработкиПроверка.Существует() Тогда',
         new=f'\tЕсли ПутьОбработки <> "{PATH_MARKER}" И НЕ ФайлОбработкиПроверка.Существует() Тогда', count=2),
    dict(name="restart: no /Execute in the restart command line",
         regex=r'\+ " /Execute """\s+\+ ПутьОбработки \+ """"',
         new=f'+ ?(ПутьОбработки = "{PATH_MARKER}", "", " /Execute """ + ПутьОбработки + """")', count=1),
    dict(name="cold start: no /Execute in the PowerShell launcher",
         old="' /Execute ' + $epfQ + ' /C '", new="' /C '", count=2),
    dict(name="cold start: no /Execute in the bash launcher",
         old="\"' /Execute '\" + ЭкранироватьБашОдинарнаяКавычка(ПутьОбработки) + \"' /C 'coldstart;'\"",
         new="\"' /C 'coldstart;'\"", count=2),
    dict(name="read-only: no confirmation dialog, the sandbox rolls changes back",
         old="Функция ПроверитьОпасныеСлова(Код)\n",
         new="Функция ПроверитьОпасныеСлова(Код)\n"
             "\t// Расширение MCPToolkit: в режиме «только чтение» код выполняется в песочнице, подтверждать нечего\n"
             "\tЕсли mcp_РежимТолькоЧтение() Тогда\n\t\tВозврат Новый Массив;\n\tКонецЕсли;\n", count=1),
    dict(name="auto-approve only where the policy allows it",
         old="Функция ВсеОперацииАвтоРазрешены(МассивОпасныхСлов)\n",
         new="Функция ВсеОперацииАвтоРазрешены(МассивОпасныхСлов)\n"
             "\tЕсли НЕ mcp_АвтоподтверждениеРазрешено() Тогда\n\t\tВозврат Ложь;\n\tКонецЕсли;\n", count=1),
    dict(name="policy check and audit before every tool (MCP, REST, proxy)",
         old="Функция ВыполнитьКомандуСУчетомКонтекста(Команда)\n",
         new="Функция ВыполнитьКомандуСУчетомКонтекста(Команда)\n"
             "\tОтказПоПолитикеMCP = mcp_ПроверитьКоманду(Команда);\n"
             "\tЕсли ОтказПоПолитикеMCP <> Неопределено Тогда\n"
             "\t\tВозврат Новый Структура(\"success, error\", Ложь, ОтказПоПолитикеMCP);\n"
             "\tКонецЕсли;\n", count=1),
    dict(name="server guard: role and kill switch",
         old="Функция ВыполнитьКомандуНаСервере(Команда)\n",
         new="Функция ВыполнитьКомандуНаСервере(Команда)\n"
             "\tОтказПоПолитикеMCP = mcp_Политика.ОтказНаСервере(Команда.tool);\n"
             "\tЕсли ОтказПоПолитикеMCP <> Неопределено Тогда\n"
             "\t\tВозврат Новый Структура(\"success, error\", Ложь, ОтказПоПолитикеMCP);\n"
             "\tКонецЕсли;\n", count=1),
    dict(name="write mode: dialog for write=true, sandbox otherwise (MCP)",
         old="\t\tАргументы.Свойство(\"code\", Код);\n\t\tМассивОпасныхСлов = ПроверитьОпасныеСлова(Код);",
         new="\t\tАргументы.Свойство(\"code\", Код);\n\t\tМассивОпасныхСлов = mcp_ОпасныеСловаПоРежиму(Код, Аргументы);",
         count=1),
    dict(name="write mode: dialog for write=true, sandbox otherwise (REST)",
         old="\t\t\tКоманда.params.Свойство(\"code\", Код);\n\t\tКонецЕсли;\n"
             "\t\tМассивОпасныхСлов = ПроверитьОпасныеСлова(Код);",
         new="\t\t\tКоманда.params.Свойство(\"code\", Код);\n\t\tКонецЕсли;\n"
             "\t\tМассивОпасныхСлов = mcp_ОпасныеСловаПоРежиму(Код, Команда.params);", count=1),
    dict(name="write mode: execute_code gets the write flag on the server",
         old="\t\tВозврат ВыполнитьКод(Код);",
         new="\t\tВозврат ВыполнитьКод(Код, mcp_Политика.ЗаписьЗапрошена(ПараметрыКоманды));", count=1),
    dict(name="write flag in the execute_code schema",
         old="\tСвойства.Вставить(\"execution_context\", СвойствоКонтекст);\n",
         new="\tСвойства.Вставить(\"execution_context\", СвойствоКонтекст);\n"
             "\tСвойства.Вставить(\"write\", Новый Структура(\"type, description\", \"boolean\",\n"
             "\t\t\"Keep the changes made by the code (MCPToolkit extension). Read-only users cannot write. In the \"\n"
             "\t\t+ \"write-with-confirmation mode the code runs in a sandbox and every change is rolled back unless \"\n"
             "\t\t+ \"write is true; with write=true the 1C user confirms the call in a dialog.\"));\n", count=1),
    dict(name="read-only sandbox for execute_code, decided on the server",
         old="Функция ВыполнитьКод(Код)\n",
         new="Функция ВыполнитьКод(Код, ЗаписьЗапрошенаMCP = Ложь)\n"
             "\t// Расширение MCPToolkit: режим доступа решает сервер. «Только чтение» и «запись» без write=true\n"
             "\t// выполняются в песочнице с откатом\n"
             "\tРежимДоступаMCP = mcp_Политика.РежимТекущегоПользователя();\n"
             "\tЕсли РежимДоступаMCP = \"Чтение\" ИЛИ РежимДоступаMCP = \"Запись\" И НЕ ЗаписьЗапрошенаMCP Тогда\n"
             "\t\tОтветПесочницы = mcp_Песочница.ВыполнитьТолькоЧтение(Код);\n"
             "\t\tЕсли НЕ ОтветПесочницы.Успех Тогда\n"
             "\t\t\tВозврат Новый Структура(\"success, error\", Ложь, ОтветПесочницы.Ошибка);\n"
             "\t\tКонецЕсли;\n"
             "\t\tВозврат Новый Структура(\"success, data, note\", Истина,\n"
             "\t\t\tБезопасноеЗначениеДляПередачи(ОтветПесочницы.Результат), ОтветПесочницы.Примечание);\n"
             "\tИначеЕсли РежимДоступаMCP = \"Нет\" Тогда\n"
             "\t\tВозврат Новый Структура(\"success, error\", Ложь, mcp_Политика.ТекстОтказаНетРоли());\n"
             "\tКонецЕсли;\n", count=1),
    dict(name="bind only to 127.0.0.1 unless the policy allows more",
         old="Функция ВычислитьАдресПривязки(Выбор, ДжейсонАдресов)\n",
         new="Функция ВычислитьАдресПривязки(Выбор, ДжейсонАдресов)\n"
             "\tЕсли mcp_ТолькоЛокальныйАдрес() Тогда\n\t\tВозврат \"127.0.0.1\";\n\tКонецЕсли;\n", count=1),
    dict(name="instructions in initialize (Streamable HTTP and legacy SSE)",
         regex=r'("1C MCP Toolkit \(Native\)", "1\.0\.0"\)\);\n)',
         new='\\1\tmcp_ДополнитьInitialize(Результат);\n', count=2),
    dict(name="after the server started: AI clients and Claude Code skill",
         old="ВстроенныйСерверЗапущен = Истина;\n\t\tМСПСессии = Новый Соответствие;",
         new="ВстроенныйСерверЗапущен = Истина;\n"
             "\t\tПодключитьОбработчикОжидания(\"mcp_ПослеЗапускаСервера\", 1, Истина);\n"
             "\t\tМСПСессии = Новый Соответствие;", count=2),
    # The only entry point of both starts: ЗапуститьВстроенныйСерверСинхронно is called from here alone, so a
    # second hook there ran mcp_ПередЗапускомСервера twice and logged the version twice.
    dict(name="before the server starts: mandatory token",
         old="Процедура ЗапуститьВстроенныйСервер()\n",
         new="Процедура ЗапуститьВстроенныйСервер()\n\tmcp_ПередЗапускомСервера();\n", count=1),
    dict(name="start the server when the extension opened the form at login",
         old="Если ЗапускатьСерверПриОткрытии = Истина И НЕ ЭтоЗапускПоПараметруЗапуска(ПараметрЗапуска) Тогда",
         new="Если (ЗапускатьСерверПриОткрытии = Истина ИЛИ mcp_ЗапуститьСерверПриОткрытии())"
             " И НЕ ЭтоЗапускПоПараметруЗапуска(ПараметрЗапуска) Тогда", count=1),
    dict(name="form by access mode: embedded server only for non-admins",
         old="Процедура ПриИзмененииРежимаПодключения(Элемент)\n",
         new="Процедура ПриИзмененииРежимаПодключения(Элемент)\n\tmcp_ЗакрепитьРежимПодключения();\n", count=1),
    dict(name="form by access mode: «your access» block, admin settings hidden from users",
         old="\tЕсли НЕ ПроксиРежим Тогда\n\t\tОбновитьСписокАдресов();\n\tКонецЕсли;\n\nКонецПроцедуры",
         new="\tЕсли НЕ ПроксиРежим Тогда\n\t\tОбновитьСписокАдресов();\n\tКонецЕсли;\n\n"
             "\tmcp_НастроитьФормуПоРежиму();\n\nКонецПроцедуры", count=1),
    dict(name="never ask 'set up AI clients?'",
         old="ОбновитьСводкуИИКлиентов(НЕ ЗначениеЗаполнено(ПараметрЗапуска));",
         new="ОбновитьСводкуИИКлиентов(НЕ ЗначениеЗаполнено(ПараметрЗапуска) И mcp_ПредлагатьНастройкуИИКлиентов());",
         count=1),
    # Claude Desktop, Cursor and Codex on Windows join the args of a stdio server without quoting, so the one arg
    # "Authorization: Bearer <token>" reaches mcp-remote split into three and the header goes out empty (401).
    # mcp-remote expands ${VAR} in header values from the server's env, where spaces are safe.
    dict(name="Claude Desktop: bearer token through env, no spaces in mcp-remote args",
         old="\t\tЕсли ЗначениеЗаполнено(Токен) Тогда\n"
             "\t\t\tАргументы.Добавить(\"--header\");\n"
             "\t\t\tАргументы.Добавить(\"Authorization: Bearer \" + Токен);\n"
             "\t\tКонецЕсли;\n",
         new="\t\tЕсли ЗначениеЗаполнено(Токен) Тогда\n"
             "\t\t\t// Расширение MCPToolkit: аргумент без пробелов, клиенты Windows склеивают args без кавычек;\n"
             "\t\t\t// mcp-remote подставляет ${AUTH_HEADER} из env сервера\n"
             "\t\t\tАргументы.Добавить(\"--header\");\n"
             "\t\t\tАргументы.Добавить(\"Authorization:${AUTH_HEADER}\");\n"
             "\t\t\tОкружение = Новый Соответствие;\n"
             "\t\t\tОкружение.Вставить(\"AUTH_HEADER\", \"Bearer \" + Токен);\n"
             "\t\t\tЗапись.Вставить(\"env\", Окружение);\n"
             "\t\tКонецЕсли;\n", count=1),
    dict(name="mandatory anonymization: on when settings load",
         old="\t\t// Ошибка чтения настроек — остаётся дефолт Истина\n\tКонецПопытки;\n",
         new="\t\t// Ошибка чтения настроек — остаётся дефолт Истина\n\tКонецПопытки;\n"
             "\tЕсли mcp_Политика.АнонимизацияОбязательна() Тогда\n"
             "\t\tИспользоватьТочнуюАнонимизацию = Истина;\n\tКонецЕсли;\n", count=1),
    dict(name="mandatory anonymization: the checkbox cannot turn it off",
         old="Процедура ИспользоватьТочнуюАнонимизациюПриИзменении(Элемент)\n",
         new="Процедура ИспользоватьТочнуюАнонимизациюПриИзменении(Элемент)\n"
             "\tЕсли НЕ ИспользоватьТочнуюАнонимизацию И mcp_Контекст().АнонимизацияОбязательна Тогда\n"
             "\t\tИспользоватьТочнуюАнонимизацию = Истина;\n"
             "\t\tПоказатьПредупреждение(, \"Анонимизация данных обязательна по политике MCP этой базы\");\n"
             "\tКонецЕсли;\n", count=1),
    # Without modality (ЗУП: РежимИспользованияМодальности = НеИспользовать) the synchronous install
    # УстановитьВнешнююКомпоненту fails, and every new build of a component in a template must be installed once:
    # the sync start chain then cannot load MCPHttp ("Тип не определен AddIn.MCPHttp.MCPHttpTransport").
    dict(name="async add-in attach when the configuration forbids modal windows",
         old="\t\tВозврат Рез <> \"Использовать\";\n\tИсключение\n\t\tВозврат Ложь; // 8.2.x",
         new="\t\tЕсли Рез <> \"Использовать\" Тогда\n"
             "\t\t\tВозврат Истина;\n"
             "\t\tКонецЕсли;\n"
             "\t\t// Расширение MCPToolkit: без модальности синхронная установка компоненты\n"
             "\t\t// (УстановитьВнешнююКомпоненту) невозможна, а новую сборку компоненты из макета надо один раз\n"
             "\t\t// поставить. Поэтому в такой конфигурации компоненты подключаются асинхронно.\n"
             "\t\tВыполнить(\"Рез = Строка(Метаданные.РежимИспользованияМодальности)\");\n"
             "\t\tВозврат Рез <> \"Использовать\";\n"
             "\tИсключение\n\t\tВозврат Ложь; // 8.2.x", count=1),
]

# Patches for every form module of the processing; count is the expected total over all forms. Component
# templates are ZIP bundles: the platform takes the component type from MANIFEST.XML and loads the whole archive
# as a library when the toolkit passes ТипВнешнейКомпоненты.Native. The toolkit's attach calls go through
# mcp_Клиент, which attaches templates without a type and installs the component if the attach fails.
FORM_PATCHES = [
    dict(name="async attach installs a ZIP component when needed",
         old='Выполнить("НачатьПодключениеВнешнейКомпоненты(ОписаниеОповещения, Местоположение, Имя, '
             'ТипВнешнейКомпоненты.Native)");',
         new="mcp_Клиент.НачатьПодключениеКомпоненты(ОписаниеОповещения, Местоположение, Имя);", count=2),
    dict(name="masking rules are common for the infobase: field rules (read)",
         regex=r'ХранилищеОбщихНастроек\.Загрузить\("MCPToolkit", "ExecuteQueryFieldRules\.(v[12])"\)',
         new=r'mcp_Политика.ЗагрузитьПравилаМаскирования("MCPToolkit", "ExecuteQueryFieldRules.\1")', count=9),
    dict(name="masking rules are common for the infobase: regex rules (read)",
         old='ХранилищеОбщихНастроек.Загрузить("ExecuteQueryRegexRules.v1", "rules")',
         new='mcp_Политика.ЗагрузитьПравилаМаскирования("ExecuteQueryRegexRules.v1", "rules")', count=2),
    dict(name="masking rules are saved by the administrator only: field rules",
         old='ХранилищеОбщихНастроек.Сохранить("MCPToolkit", ИмяХранилищаПравилТочнойАнонимизации(), НаборПравил)',
         new='mcp_Политика.СохранитьПравилаМаскирования("MCPToolkit", ИмяХранилищаПравилТочнойАнонимизации(), '
             'НаборПравил)', count=1),
    dict(name="masking rules are saved by the administrator only: regex rules",
         old='ХранилищеОбщихНастроек.Сохранить("ExecuteQueryRegexRules.v1", "rules", ',
         new='mcp_Политика.СохранитьПравилаМаскирования("ExecuteQueryRegexRules.v1", "rules", ', count=2),
    dict(name="sync attach installs a ZIP component when needed",
         regex=r'(?<![\w.])ПодключитьВнешнююКомпоненту\((\s*)"Обработка\.' + DP_NAME + r'\.Макет\.',
         new=r'mcp_Клиент.ПодключитьКомпонентуСинхронно(\1"Обработка.' + DP_NAME + '.Макет.', count=8),
]

MD_NS = ('xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:app="http://v8.1c.ru/8.2/managed-application/core" '
         'xmlns:cfg="http://v8.1c.ru/8.1/data/enterprise/current-config" '
         'xmlns:cmi="http://v8.1c.ru/8.2/managed-application/cmi" xmlns:ent="http://v8.1c.ru/8.1/data/enterprise" '
         'xmlns:lf="http://v8.1c.ru/8.2/managed-application/logform" xmlns:style="http://v8.1c.ru/8.1/data/ui/style" '
         'xmlns:sys="http://v8.1c.ru/8.1/data/ui/fonts/system" xmlns:v8="http://v8.1c.ru/8.1/data/core" '
         'xmlns:v8ui="http://v8.1c.ru/8.1/data/ui" xmlns:web="http://v8.1c.ru/8.1/data/ui/colors/web" '
         'xmlns:win="http://v8.1c.ru/8.1/data/ui/colors/windows" xmlns:xen="http://v8.1c.ru/8.3/xcf/enums" '
         'xmlns:xpr="http://v8.1c.ru/8.3/xcf/predef" xmlns:xr="http://v8.1c.ru/8.3/xcf/readable" '
         'xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
         'version="2.20"')
FORM_NS = ('xmlns="http://v8.1c.ru/8.3/xcf/logform" xmlns:app="http://v8.1c.ru/8.2/managed-application/core" '
           'xmlns:cfg="http://v8.1c.ru/8.1/data/enterprise/current-config" '
           'xmlns:dcscor="http://v8.1c.ru/8.1/data-composition-system/core" '
           'xmlns:dcssch="http://v8.1c.ru/8.1/data-composition-system/schema" '
           'xmlns:dcsset="http://v8.1c.ru/8.1/data-composition-system/settings" '
           'xmlns:ent="http://v8.1c.ru/8.1/data/enterprise" xmlns:lf="http://v8.1c.ru/8.2/managed-application/logform" '
           'xmlns:style="http://v8.1c.ru/8.1/data/ui/style" xmlns:sys="http://v8.1c.ru/8.1/data/ui/fonts/system" '
           'xmlns:v8="http://v8.1c.ru/8.1/data/core" xmlns:v8ui="http://v8.1c.ru/8.1/data/ui" '
           'xmlns:web="http://v8.1c.ru/8.1/data/ui/colors/web" xmlns:win="http://v8.1c.ru/8.1/data/ui/colors/windows" '
           'xmlns:xr="http://v8.1c.ru/8.3/xcf/readable" xmlns:xs="http://www.w3.org/2001/XMLSchema" '
           'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" version="2.20"')
# Class ids of the contained objects of a configuration root (the same in every extension dump).
CONFIGURATION_CLASS_IDS = [
    "9cd510cd-abfc-11d4-9434-004095e12fc7", "9fcd25a0-4822-11d4-9414-008048da11f9",
    "e3687481-0a87-462c-a166-9f34594f9bba", "9de14907-ec23-4a07-96f0-85521cb6b53b",
    "51f2d5d8-ea4d-4064-8892-82951750031e", "e68182ea-4237-4383-967f-90c1e3370bc7",
    "fb282519-d103-4dd3-bc12-cb271d631dfc",
]


def uid(key):
    """Stable UUID for an object of the extension: regenerating keeps ids, so 1C sees the same objects."""
    return str(uuid.uuid5(UUID_NS, f"{EXT_NAME}:{key}"))


def esc(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def ru(text, indent):
    pad = "\t" * indent
    return (f"{pad}<v8:item>\n{pad}\t<v8:lang>ru</v8:lang>\n{pad}\t<v8:content>{esc(text)}</v8:content>\n"
            f"{pad}</v8:item>")


def write(path, data, bom=True):
    """Write a dump file: text gets CRLF line endings and a UTF-8 BOM like the rest of src/cfe."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if isinstance(data, str):
        data = data.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
        if bom:
            data = b"\xef\xbb\xbf" + data
    with open(path, "wb") as f:
        f.write(data)


def read_text(path):
    with open(path, "rb") as f:
        raw = f.read()
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    return raw.decode("utf-8").replace("\r\n", "\n")


def md_object(kind, uuid_value, body, internal=None):
    internal_xml = f"\t\t<InternalInfo>\n{internal}\t\t</InternalInfo>\n" if internal is not None else ""
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<MetaDataObject {MD_NS}>\n\t<{kind} uuid="{uuid_value}">\n'
            f"{internal_xml}{body}\t</{kind}>\n</MetaDataObject>\n")


def generated_type(name, category):
    return (f'\t\t\t<xr:GeneratedType name="{name}" category="{category}">\n'
            f"\t\t\t\t<xr:TypeId>{uid('type:' + name)}</xr:TypeId>\n"
            f"\t\t\t\t<xr:ValueId>{uid('value:' + name)}</xr:ValueId>\n\t\t\t</xr:GeneratedType>\n")


def synonym(text):
    return f"\t\t\t<Synonym>\n{ru(text, 4)}\n\t\t\t</Synonym>\n"


# ─── own objects ──────────────────────────────────────────────────────────────

def configuration_xml(version, child_objects, base):
    contained = "".join(
        f"\t\t\t<xr:ContainedObject>\n\t\t\t\t<xr:ClassId>{cid}</xr:ClassId>\n"
        f"\t\t\t\t<xr:ObjectId>{uid('configuration:' + cid)}</xr:ObjectId>\n\t\t\t</xr:ContainedObject>\n"
        for cid in CONFIGURATION_CLASS_IDS)
    internal = (contained + "\t\t\t<xr:PropertyState>\n\t\t\t\t<xr:Property>ManagedApplicationModule</xr:Property>\n"
                "\t\t\t\t<xr:State>Extended</xr:State>\n\t\t\t</xr:PropertyState>\n")
    children = "".join(f"\t\t\t<{kind}>{name}</{kind}>\n" for kind, name in child_objects)
    body = (
        "\t\t<Properties>\n\t\t\t<ObjectBelonging>Adopted</ObjectBelonging>\n"
        f"\t\t\t<Name>{EXT_NAME}</Name>\n" + synonym("MCP для ИИ-агентов") +
        "\t\t\t<Comment>Сгенерировано generator/gen_extension.py из 1C MCP Toolkit</Comment>\n"
        "\t\t\t<ConfigurationExtensionPurpose>AddOn</ConfigurationExtensionPurpose>\n"
        "\t\t\t<KeepMappingToExtendedConfigurationObjectsByIDs>false</KeepMappingToExtendedConfigurationObjectsByIDs>\n"
        f"\t\t\t<NamePrefix>{PREFIX}</NamePrefix>\n"
        f"\t\t\t<ConfigurationExtensionCompatibilityMode>{base['compat']}</ConfigurationExtensionCompatibilityMode>\n"
        "\t\t\t<DefaultRunMode>ManagedApplication</DefaultRunMode>\n"
        "\t\t\t<UsePurposes>\n\t\t\t\t<v8:Value xsi:type=\"app:ApplicationUsePurpose\">PlatformApplication</v8:Value>\n"
        "\t\t\t</UsePurposes>\n\t\t\t<ScriptVariant>Russian</ScriptVariant>\n\t\t\t<DefaultRoles/>\n"
        "\t\t\t<Vendor/>\n"
        f"\t\t\t<Version>{version}</Version>\n\t\t\t<DefaultLanguage>Language.{base['language']}</DefaultLanguage>\n"
        "\t\t\t<BriefInformation/>\n\t\t\t<DetailedInformation/>\n\t\t\t<Copyright/>\n"
        "\t\t\t<VendorInformationAddress/>\n\t\t\t<ConfigurationInformationAddress/>\n"
        f"\t\t\t<InterfaceCompatibilityMode>{base['interface']}</InterfaceCompatibilityMode>\n"
        "\t\t</Properties>\n\t\t<ChildObjects>\n" + children + "\t\t</ChildObjects>\n")
    return md_object("Configuration", uid("configuration"), body, internal)


def language_xml(base):
    body = ("\t\t<Properties>\n\t\t\t<ObjectBelonging>Adopted</ObjectBelonging>\n"
            f"\t\t\t<Name>{base['language']}</Name>\n\t\t\t<Comment/>\n"
            f"\t\t\t<ExtendedConfigurationObject>{base['language_uuid']}</ExtendedConfigurationObject>\n"
            f"\t\t\t<LanguageCode>{base['language_code']}</LanguageCode>\n\t\t</Properties>\n")
    return md_object("Language", uid("language:" + base["language"]), body, internal="")


def base_from_dump(config_dir):
    """Main language (name, UUID, code) and modes of a configuration from its XML dump."""
    with open(os.path.join(config_dir, "Configuration.xml"), encoding="utf-8-sig") as f:
        cfg = f.read()

    def prop(tag):
        found = re.search(rf"<{tag}>([^<]*)</{tag}>", cfg)
        return found.group(1) if found else None

    language = (prop("DefaultLanguage") or "Language.Русский").split(".", 1)[1]
    with open(os.path.join(config_dir, "Languages", language + ".xml"), encoding="utf-8-sig") as f:
        lang = f.read()
    return {
        "language": language,
        "language_uuid": re.search(r'<Language uuid="([^"]+)"', lang).group(1),
        "language_code": re.search(r"<LanguageCode>([^<]*)</LanguageCode>", lang).group(1),
        "interface": prop("InterfaceCompatibilityMode") or INTERFACE_COMPATIBILITY,
        "config_compat": prop("CompatibilityMode"),
    }


def compat_tuple(mode):
    """Version8_3_14 -> (8, 3, 14); DontUse and unknown -> None."""
    found = re.fullmatch(r"Version(\d+)_(\d+)_(\d+)", mode or "")
    return tuple(int(x) for x in found.groups()) if found else None


def role_xml(name, title, comment):
    body = (f"\t\t<Properties>\n\t\t\t<Name>{name}</Name>\n" + synonym(title) +
            f"\t\t\t<Comment>{esc(comment)}</Comment>\n\t\t</Properties>\n")
    return md_object("Role", uid("role:" + name), body)


def rights_xml(objects):
    parts = ['<?xml version="1.0" encoding="UTF-8"?>\n'
             '<Rights xmlns="http://v8.1c.ru/8.2/roles" xmlns:xs="http://www.w3.org/2001/XMLSchema" '
             'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Rights" version="2.20">\n'
             "\t<setForNewObjects>false</setForNewObjects>\n\t<setForAttributesByDefault>true</setForAttributesByDefault>\n"
             "\t<independentRightsOfChildObjects>false</independentRightsOfChildObjects>\n"]
    for name, rights in objects:
        parts.append(f"\t<object>\n\t\t<name>{name}</name>\n")
        for right in rights:
            parts.append(f"\t\t<right>\n\t\t\t<name>{right}</name>\n\t\t\t<value>true</value>\n\t\t</right>\n")
        parts.append("\t</object>\n")
    parts.append("</Rights>\n")
    return "".join(parts)


def common_module_xml(name, title, flags):
    def flag(key):
        return "true" if flags.get(key) else "false"
    body = (f"\t\t<Properties>\n\t\t\t<Name>{name}</Name>\n" + synonym(title) + "\t\t\t<Comment/>\n"
            f"\t\t\t<Global>{flag('Global')}</Global>\n"
            f"\t\t\t<ClientManagedApplication>{flag('ClientManagedApplication')}</ClientManagedApplication>\n"
            f"\t\t\t<Server>{flag('Server')}</Server>\n\t\t\t<ExternalConnection>false</ExternalConnection>\n"
            "\t\t\t<ClientOrdinaryApplication>false</ClientOrdinaryApplication>\n"
            f"\t\t\t<ServerCall>{flag('ServerCall')}</ServerCall>\n\t\t\t<Privileged>false</Privileged>\n"
            "\t\t\t<ReturnValuesReuse>DontUse</ReturnValuesReuse>\n\t\t</Properties>\n")
    return md_object("CommonModule", uid("module:" + name), body)


def bsp_adopted_modules(config_dir):
    """BSP_ADOPTED entries whose method exists in the configuration dump, with the module flags of the dump."""
    found = {}
    for module, method, depends_on in BSP_ADOPTED:
        if depends_on and depends_on not in found:
            continue
        descriptor = os.path.join(config_dir, "CommonModules", module + ".xml")
        source = os.path.join(config_dir, "CommonModules", module, "Ext", "Module.bsl")
        if not (os.path.isfile(descriptor) and os.path.isfile(source)):
            continue
        if not re.search(rf"^\s*Процедура\s+{method}\s*\(", read_text(source), re.MULTILINE):
            continue
        xml = read_text(descriptor)
        flags = {}
        for flag in ADOPTED_MODULE_FLAGS:
            value = re.search(rf"<{flag}>(true|false)</{flag}>", xml)
            flags[flag] = value.group(1) if value else "false"
        found[module] = flags
    return found


def adopted_module_xml(name, flags):
    # Mapping to the configuration is by name (KeepMappingToExtendedConfigurationObjectsByIDs = false), so the
    # descriptor needs no UUID of the base object; the flags must match the base module
    body = (f"\t\t<Properties>\n\t\t\t<ObjectBelonging>Adopted</ObjectBelonging>\n\t\t\t<Name>{name}</Name>\n"
            "\t\t\t<Comment/>\n" + "".join(f"\t\t\t<{flag}>{flags[flag]}</{flag}>\n" for flag in ADOPTED_MODULE_FLAGS)
            + "\t\t</Properties>\n")
    return md_object("CommonModule", uid("adopted-module:" + name), body)


def subsystem_xml():
    body = (f"\t\t<Properties>\n\t\t\t<Name>{SUBSYSTEM}</Name>\n" + synonym("MCP") +
            "\t\t\t<Comment/>\n\t\t\t<IncludeHelpInContents>true</IncludeHelpInContents>\n"
            "\t\t\t<IncludeInCommandInterface>true</IncludeInCommandInterface>\n"
            "\t\t\t<UseOneCommand>false</UseOneCommand>\n"
            "\t\t\t<Explanation>\n" + ru("MCP-сервер 1С для ИИ-агентов: ваш доступ по ролям, сервер, ИИ-клиенты; "
                                         "администратору также настройки базы", 4) + "\n\t\t\t</Explanation>\n"
            "\t\t\t<Picture/>\n\t\t\t<Content>\n"
            f'\t\t\t\t<xr:Item xsi:type="xr:MDObjectRef">DataProcessor.{DP_NAME}</xr:Item>\n'
            f'\t\t\t\t<xr:Item xsi:type="xr:MDObjectRef">CommonForm.{SETTINGS_FORM}</xr:Item>\n'
            "\t\t\t</Content>\n\t\t</Properties>\n\t\t<ChildObjects/>\n")
    return md_object("Subsystem", uid("subsystem:" + SUBSYSTEM), body)


def common_form_xml():
    body = (f"\t\t<Properties>\n\t\t\t<Name>{SETTINGS_FORM}</Name>\n" + synonym("Настройки MCP") +
            "\t\t\t<Comment/>\n\t\t\t<FormType>Managed</FormType>\n"
            "\t\t\t<IncludeHelpInContents>false</IncludeHelpInContents>\n\t\t\t<UsePurposes>\n"
            '\t\t\t\t<v8:Value xsi:type="app:ApplicationUsePurpose">PlatformApplication</v8:Value>\n'
            "\t\t\t</UsePurposes>\n\t\t\t<UseStandardCommands>false</UseStandardCommands>\n"
            "\t\t\t<ExtendedPresentation/>\n\t\t\t<Explanation/>\n\t\t</Properties>\n")
    return md_object("CommonForm", uid("form:" + SETTINGS_FORM), body)


def settings_form_body():
    """Form.xml of mcp_НастройкиMCP: one field per policy setting, a read-only base description on top."""
    ids = iter(range(1, 1000))
    items = []

    def field(tag, name, extra):
        item_id = next(ids)
        items.append(
            f'\t\t<{tag} name="{name}" id="{item_id}">\n\t\t\t<DataPath>{name}</DataPath>\n{extra}'
            f'\t\t\t<ContextMenu name="{name}КонтекстноеМеню" id="{next(ids)}"/>\n'
            f'\t\t\t<ExtendedTooltip name="{name}РасширеннаяПодсказка" id="{next(ids)}"/>\n\t\t</{tag}>\n')

    field("InputField", "ОписаниеБазы", "\t\t\t<ReadOnly>true</ReadOnly>\n")
    for name, _title, kind in SETTINGS_FIELDS:
        if kind == "bool":
            field("CheckBoxField", name, "\t\t\t<TitleLocation>Right</TitleLocation>\n")
        else:
            field("InputField", name, "\t\t\t<TitleLocation>Top</TitleLocation>\n\t\t\t<MultiLine>true</MultiLine>\n"
                                      "\t\t\t<Height>5</Height>\n")

    string_type = ("\t\t\t<Type>\n\t\t\t\t<v8:Type>xs:string</v8:Type>\n\t\t\t\t<v8:StringQualifiers>\n"
                   "\t\t\t\t\t<v8:Length>0</v8:Length>\n\t\t\t\t\t<v8:AllowedLength>Variable</v8:AllowedLength>\n"
                   "\t\t\t\t</v8:StringQualifiers>\n\t\t\t</Type>\n")
    bool_type = "\t\t\t<Type>\n\t\t\t\t<v8:Type>xs:boolean</v8:Type>\n\t\t\t</Type>\n"
    attributes = [f'\t\t<Attribute name="ОписаниеБазы" id="1">\n\t\t\t<Title>\n{ru("База", 4)}\n\t\t\t</Title>\n'
                  f"{string_type}\t\t</Attribute>\n"]
    for number, (name, title, kind) in enumerate(SETTINGS_FIELDS, start=2):
        attributes.append(f'\t\t<Attribute name="{name}" id="{number}">\n\t\t\t<Title>\n{ru(title, 4)}\n\t\t\t</Title>\n'
                          f"{bool_type if kind == 'bool' else string_type}\t\t</Attribute>\n")
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<Form {FORM_NS}>\n'
            f"\t<Title>\n{ru('Настройки MCP', 2)}\n\t</Title>\n\t<AutoTitle>false</AutoTitle>\n"
            '\t<AutoCommandBar name="ФормаКоманднаяПанель" id="-1">\n\t\t<ChildItems>\n'
            '\t\t\t<Button name="ФормаЗаписатьИЗакрыть" id="900">\n\t\t\t\t<Type>CommandBarButton</Type>\n'
            "\t\t\t\t<DefaultButton>true</DefaultButton>\n"
            "\t\t\t\t<CommandName>Form.Command.ЗаписатьИЗакрыть</CommandName>\n"
            '\t\t\t\t<ExtendedTooltip name="ФормаЗаписатьИЗакрытьРасширеннаяПодсказка" id="901"/>\n'
            "\t\t\t</Button>\n\t\t</ChildItems>\n\t</AutoCommandBar>\n"
            '\t<Events>\n\t\t<Event name="OnCreateAtServer">ПриСозданииНаСервере</Event>\n\t</Events>\n'
            "\t<ChildItems>\n" + "".join(items) + "\t</ChildItems>\n\t<Attributes>\n" + "".join(attributes) +
            "\t</Attributes>\n\t<Commands>\n"
            f'\t\t<Command name="ЗаписатьИЗакрыть" id="1">\n\t\t\t<Title>\n{ru("Записать и закрыть", 4)}\n\t\t\t</Title>\n'
            "\t\t\t<Action>ЗаписатьИЗакрыть</Action>\n\t\t</Command>\n\t</Commands>\n</Form>\n")


# ─── data processor from the toolkit ─────────────────────────────────────────

def data_processor_xml(forms, templates):
    internal = (generated_type(f"DataProcessorObject.{DP_NAME}", "Object") +
                generated_type(f"DataProcessorManager.{DP_NAME}", "Manager"))
    children = "".join(f"\t\t\t<Form>{f}</Form>\n" for f in forms) + \
        "".join(f"\t\t\t<Template>{t}</Template>\n" for t in templates)
    body = (f"\t\t<Properties>\n\t\t\t<Name>{DP_NAME}</Name>\n" + synonym("MCP-сервер для ИИ-агентов") +
            "\t\t\t<Comment>1C MCP Toolkit: встроенный MCP-сервер в клиенте 1С</Comment>\n"
            "\t\t\t<UseStandardCommands>true</UseStandardCommands>\n"
            f"\t\t\t<DefaultForm>DataProcessor.{DP_NAME}.Form.Форма</DefaultForm>\n\t\t\t<AuxiliaryForm/>\n"
            "\t\t\t<IncludeHelpInContents>false</IncludeHelpInContents>\n\t\t\t<ExtendedPresentation/>\n"
            "\t\t\t<Explanation/>\n\t\t</Properties>\n\t\t<ChildObjects>\n" + children + "\t\t</ChildObjects>\n")
    return md_object("DataProcessor", uid("dataprocessor"), body, internal)


def normalize_dashes(text):
    """The repo's bsl-precommit blocks a commit on em and en dashes in BSL (InvalidCharacterInFile); the toolkit
    uses them in comments and messages."""
    return text.replace("—", "-").replace("–", "-")


def rename_refs(text):
    return (text.replace(f"ВнешняяОбработка.{SOURCE_DP}.", f"Обработка.{DP_NAME}.")
            .replace(f"ExternalDataProcessorObject.{SOURCE_DP}", f"DataProcessorObject.{DP_NAME}")
            .replace(f"ExternalDataProcessor.{SOURCE_DP}", f"DataProcessor.{DP_NAME}"))


def patch_text(text, patch):
    """Apply one patch; returns the new text and the number of matches."""
    if "regex" in patch:
        return re.subn(patch["regex"], patch["new"], text)
    return text.replace(patch["old"], patch["new"]), text.count(patch["old"])


def check_count(patch, found):
    if found != patch["count"]:
        sys.exit(f"patch '{patch['name']}': expected {patch['count']} matches, found {found}. "
                 f"The toolkit code changed: update the patches in {__file__}")
    return f"  {found} x {patch['name']}"


def apply_patches(text, toolkit_rev):
    report = []
    for patch in PATCHES:
        text, found = patch_text(text, patch)
        report.append(check_count(patch, found))
    header = ("// Сгенерировано generator/gen_extension.py из 1C MCP Toolkit " + toolkit_rev + ".\n"
              "// Руками не править: правки кода тулкита в PATCHES генератора, свой код в own/form_additions.bsl.\n")
    return header + text + read_text(os.path.join(OWN, "form_additions.bsl")), report


def patch_default_regex_rules(data):
    """Default regex rules know only Russian legal forms; add ТОО (Kazakhstan) and ОсОО (Kyrgyzstan)."""
    bom = data.startswith(b"\xef\xbb\xbf")
    text = data.decode("utf-8-sig")
    old, new = "(ООО|ОАО|", "(ООО|ТОО|ОсОО|ОАО|"
    if text.count(old) != 3:
        sys.exit(f"default regex rules: expected 3 legal form groups, found {text.count(old)}")
    return (b"\xef\xbb\xbf" if bom else b"") + text.replace(old, new).encode("utf-8")


def binary_platform(data):
    """(os, arch) of a native component binary, from its header."""
    if data[:2] == b"MZ":
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        machine = struct.unpack_from("<H", data, pe + 4)[0]
        return "Windows", {0x8664: "x86_64", 0x14C: "i386", 0xAA64: "ARM64"}.get(machine, f"0x{machine:X}")
    if data[:4] == b"\x7fELF":
        machine = struct.unpack_from("<H", data, 18)[0]
        return "Linux", {0x3E: "x86_64", 0x03: "i386", 0xB7: "ARM64"}.get(machine, f"0x{machine:X}")
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe"):
        return "MacOS", "x86_64"
    return None, None


def component_bundle(name, template_bin, components_dir):
    """ZIP with MANIFEST.XML; the platform picks the binary for the client OS and bitness."""
    entries = {}
    os_name, arch = binary_platform(template_bin)
    if os_name:
        entries[(os_name, arch)] = template_bin
    extra_dir = os.path.join(components_dir, name) if components_dir else None
    if extra_dir and os.path.isdir(extra_dir):
        for file_name, platform in PLATFORM_FILES.items():
            path = os.path.join(extra_dir, file_name)
            if os.path.isfile(path):
                with open(path, "rb") as f:
                    data = f.read()
                detected = binary_platform(data)
                if detected[0] != platform[0] or (platform[0] != "MacOS" and detected[1] != platform[1]):
                    sys.exit(f"{path}: binary is {detected}, file name says {platform}")
                entries[platform] = data
    if not entries:
        sys.exit(f"{name}: no native binaries")
    suffix = {"Windows": ".dll", "Linux": ".so", "MacOS": ".dylib"}
    manifest = ['<?xml version="1.0" encoding="UTF-8"?>', '<bundle xmlns="http://v8.1c.ru/8.2/addin/bundle">']
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        for (os_name, arch), data in sorted(entries.items()):
            # The platform keeps installed components by file name (%APPDATA%\1C\1cv8\ExtCompT) and loads the
            # installed copy again after an update; a content hash in the name makes a new build install anew
            digest = hashlib.sha256(data).hexdigest()[:8]
            file_name = f"{'lib' if os_name != 'Windows' else ''}{name}_{os_name}_{arch}_{digest}{suffix[os_name]}"
            info = zipfile.ZipInfo(file_name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            bundle.writestr(info, data)
            manifest.append(f'  <component os="{os_name}" path="{file_name}" type="native" arch="{arch}"/>')
        manifest.append("</bundle>")
        info = zipfile.ZipInfo("MANIFEST.XML", date_time=(2026, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        bundle.writestr(info, ("\r\n".join(manifest) + "\r\n").encode("utf-8"))
    return buffer.getvalue(), sorted(entries)


def with_component_platforms(module, component_platforms):
    """mcp_Клиент with ПлатформыКомпонент filled in: per template, the ТипПлатформы values it has a build for."""
    if module.count(PLATFORMS_MARKER) != 1:
        sys.exit(f"mcp_Клиент: expected one line {PLATFORMS_MARKER.strip()!r}")
    lines = []
    for template, platforms in sorted(component_platforms.items()):
        unknown = [p for p in platforms if p not in PLATFORM_TYPES]
        if unknown:
            sys.exit(f"{template}: no ТипПлатформы value for {unknown}")
        names = ",".join(PLATFORM_TYPES[p] for p in platforms)
        lines.append(f'    Платформы.Вставить("{template}", "{names}");\n')
    return module.replace(PLATFORMS_MARKER, "".join(lines))


def toolkit_revision(toolkit):
    try:
        rev = subprocess.run(["git", "-C", toolkit, "describe", "--always", "--dirty"], capture_output=True,
                             text=True, check=True).stdout.strip()
        return rev or "(unknown)"
    except (OSError, subprocess.CalledProcessError):
        return "(not a git checkout)"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--toolkit", default=os.path.join(REPO, "toolkit"), help="1c-mcp-toolkit checkout")
    parser.add_argument("--base-config", help="XML dump of the target configuration (language, interface mode)")
    parser.add_argument("--base-language", help="UUID of the main language object of the target configuration")
    parser.add_argument("--interface-compat", help="InterfaceCompatibilityMode of the target configuration")
    parser.add_argument("--compat", default=COMPATIBILITY, help="extension compatibility mode")
    parser.add_argument("--version", default=datetime.datetime.now().strftime("%Y.%m.%d.%H%M"))
    parser.add_argument("--components", help="native binaries per platform, see the module docstring")
    parser.add_argument("--require-platforms", type=int, default=0,
                        help="fail unless every cross-platform component has at least this many platforms")
    parser.add_argument("--no-bsp", action="store_true",
                        help="do not adopt BSP modules (access group profiles) even if --base-config has them")
    parser.add_argument("--out", default=os.path.join(REPO, "build", "src"))
    args = parser.parse_args()

    if args.base_config:
        base = base_from_dump(args.base_config)
    else:
        base = {"language": "Русский", "language_uuid": uid("placeholder-base-language"), "language_code": "ru",
                "interface": INTERFACE_COMPATIBILITY, "config_compat": None}
        if not args.base_language:
            print("no --base-config: placeholder language UUID, Designer will offer to fix it on load")
    if args.base_language:
        base["language_uuid"] = str(uuid.UUID(args.base_language))
    if args.interface_compat:
        base["interface"] = args.interface_compat
    base["compat"] = args.compat
    config_compat = compat_tuple(base.get("config_compat"))
    if config_compat and compat_tuple(args.compat) and compat_tuple(args.compat) > config_compat:
        # Не выше режима совместимости самой конфигурации
        base["compat"] = base["config_compat"]
    source = os.path.join(args.toolkit, "1c", SOURCE_DP, SOURCE_DP)
    if not os.path.isdir(source):
        sys.exit(f"no toolkit data processor dump in {source}")
    out = os.path.abspath(args.out)
    if os.path.isdir(out):
        shutil.rmtree(out)
    rev = toolkit_revision(args.toolkit)

    # Data processor: forms, templates, object module
    dp_dir = os.path.join(out, "DataProcessors", DP_NAME)
    forms = [n[:-4] for n in sorted(os.listdir(os.path.join(source, "Forms"))) if n.endswith(".xml")]
    templates = [n[:-4] for n in sorted(os.listdir(os.path.join(source, "Templates"))) if n.endswith(".xml")]
    report = []
    form_patch_counts = [0] * len(FORM_PATCHES)
    for form in forms:
        descriptor = read_text(os.path.join(source, "Forms", form + ".xml"))
        descriptor = re.sub(r'(<Form uuid=")[^"]+(")', rf'\g<1>{uid("dpform:" + form)}\2', descriptor, count=1)
        write(os.path.join(dp_dir, "Forms", form + ".xml"), descriptor)
        form_xml = rename_refs(read_text(os.path.join(source, "Forms", form, "Ext", "Form.xml")))
        if form == "Форма":
            for patch in FORM_XML_PATCHES:
                form_xml, found = patch_text(form_xml, patch)
                report.append(check_count(patch, found))
        write(os.path.join(dp_dir, "Forms", form, "Ext", "Form.xml"), form_xml)
        module = rename_refs(read_text(os.path.join(source, "Forms", form, "Ext", "Form", "Module.bsl")))
        for number, patch in enumerate(FORM_PATCHES):
            module, found = patch_text(module, patch)
            form_patch_counts[number] += found
        if form == "Форма":
            module, main_report = apply_patches(module, rev)
            report += main_report
        write(os.path.join(dp_dir, "Forms", form, "Ext", "Form", "Module.bsl"), normalize_dashes(module))
    report += [check_count(patch, found) for patch, found in zip(FORM_PATCHES, form_patch_counts)]
    bundles = []
    component_platforms = {}
    for template in templates:
        descriptor = read_text(os.path.join(source, "Templates", template + ".xml"))
        descriptor = re.sub(r'(<Template uuid=")[^"]+(")', rf'\g<1>{uid("dptemplate:" + template)}\2', descriptor,
                            count=1)
        with open(os.path.join(source, "Templates", template, "Ext", "Template.bin"), "rb") as f:
            data = f.read()
        if template == "НастройкиRegexПоУмолчанию":
            data = patch_default_regex_rules(data)
        if template in COMPONENTS:
            data, platforms = component_bundle(template, data, args.components)
            bundles.append(f"  {template}: " + ", ".join(f"{o} {a}" for o, a in platforms))
            component_platforms[template] = platforms
            oses = COMPONENT_OSES.get(template)
            expected = sum(1 for os_name, _ in PLATFORM_FILES.values() if oses is None or os_name in oses)
            required = min(args.require_platforms, expected)
            if len(platforms) < required:
                sys.exit(f"{template}: {len(platforms)} platforms, required {required}")
            platforms_text = "все платформы" if oses is None else ", ".join(sorted(oses))
            descriptor = descriptor.replace("</Comment>", f" (ZIP с MANIFEST.XML, {platforms_text})</Comment>", 1)
        write(os.path.join(dp_dir, "Templates", template + ".xml"), descriptor)
        write(os.path.join(dp_dir, "Templates", template, "Ext", "Template.bin"), data)
    write(os.path.join(dp_dir, "Ext", "ObjectModule.bsl"),
          rename_refs(read_text(os.path.join(source, "Ext", "ObjectModule.bsl"))))
    write(os.path.join(out, "DataProcessors", DP_NAME + ".xml"), data_processor_xml(forms, templates))

    # Own objects
    write(os.path.join(out, "Languages", base["language"] + ".xml"), language_xml(base))
    write(os.path.join(out, "Subsystems", SUBSYSTEM + ".xml"), subsystem_xml())
    common_rights = [(f"DataProcessor.{DP_NAME}", ["Use", "View"]), (f"Subsystem.{SUBSYSTEM}", ["View"])]
    for name, title, comment in ROLES:
        write(os.path.join(out, "Roles", name + ".xml"), role_xml(name, title, comment))
        # Роль маскирования только включает маскирование, доступа к MCP она не даёт
        rights = [] if name == MASKING_ROLE else list(common_rights)
        if name == "mcp_Администратор":
            rights.append((f"CommonForm.{SETTINGS_FORM}", ["View"]))
        write(os.path.join(out, "Roles", name, "Ext", "Rights.xml"), rights_xml(rights))
    for name, title, flags in COMMON_MODULES:
        write(os.path.join(out, "CommonModules", name + ".xml"), common_module_xml(name, title, flags))
        module = read_text(os.path.join(OWN, "CommonModules", name, "Ext", "Module.bsl"))
        module = module.replace("@ИмяРасширения@", EXT_NAME)
        if name == "mcp_Клиент":
            module = with_component_platforms(module, component_platforms)
        write(os.path.join(out, "CommonModules", name, "Ext", "Module.bsl"), module)
    write(os.path.join(out, "CommonForms", SETTINGS_FORM + ".xml"), common_form_xml())
    write(os.path.join(out, "CommonForms", SETTINGS_FORM, "Ext", "Form.xml"), settings_form_body())
    write(os.path.join(out, "CommonForms", SETTINGS_FORM, "Ext", "Form", "Module.bsl"),
          read_text(os.path.join(OWN, "CommonForms", SETTINGS_FORM, "Ext", "Form", "Module.bsl")))
    write(os.path.join(out, "Ext", "ManagedApplicationModule.bsl"),
          read_text(os.path.join(OWN, "Ext", "ManagedApplicationModule.bsl")))
    adopted = {} if args.no_bsp or not args.base_config else bsp_adopted_modules(args.base_config)
    for name, flags in adopted.items():
        write(os.path.join(out, "CommonModules", name + ".xml"), adopted_module_xml(name, flags))
        write(os.path.join(out, "CommonModules", name, "Ext", "Module.bsl"),
              read_text(os.path.join(OWN, "Adopted", "CommonModules", name, "Ext", "Module.bsl")))
    children = ([("Language", base["language"]), ("Subsystem", SUBSYSTEM)] + [("Role", r[0]) for r in ROLES] +
                [("CommonModule", m[0]) for m in COMMON_MODULES] + [("CommonModule", m) for m in adopted] +
                [("CommonForm", SETTINGS_FORM), ("DataProcessor", DP_NAME)])
    write(os.path.join(out, "Configuration.xml"), configuration_xml(args.version, children, base))

    print(f"{out}: version {args.version}, language {base['language']} {base['language_uuid']}, "
          f"interface {base['interface']}, compatibility {base['compat']}, toolkit {rev}")
    print("BSP access group profiles: " + (", ".join(adopted) if adopted else "no (no BSP in --base-config)"))
    print("patches:\n" + "\n".join(report))
    print("component bundles:\n" + "\n".join(bundles))


if __name__ == "__main__":
    main()
