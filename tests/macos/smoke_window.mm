// A window of the smoke test process for ScreenCapture to find and capture (screencapture_smoke.cpp). Kept apart
// from the Native API headers, whose Windows-style macros break the Apple SDK headers.

#import <Cocoa/Cocoa.h>

static NSWindow* g_window;

extern "C" void PumpEvents(double seconds) {
    NSDate* until = [NSDate dateWithTimeIntervalSinceNow:seconds];
    while (until.timeIntervalSinceNow > 0) {
        NSEvent* event = [NSApp nextEventMatchingMask:NSEventMaskAny
                                            untilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]
                                               inMode:NSDefaultRunLoopMode
                                              dequeue:YES];
        if (event) [NSApp sendEvent:event];
    }
}

// 640x400 content at x = 100: the checks expect a 640 points wide window
extern "C" void ShowTestWindow() {
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
    [NSApp finishLaunching];
    g_window = [[NSWindow alloc] initWithContentRect:NSMakeRect(100, 100, 640, 400)
                                           styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable
                                             backing:NSBackingStoreBuffered
                                               defer:NO];
    g_window.title = @"ScreenCapture smoke test";
    g_window.backgroundColor = NSColor.whiteColor;
    NSTextField* label = [NSTextField labelWithString:@"1C ScreenCapture smoke test"];
    label.font = [NSFont systemFontOfSize:28];
    label.frame = NSMakeRect(40, 180, 560, 40);
    [g_window.contentView addSubview:label];
    [g_window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
    PumpEvents(1.5);
}
