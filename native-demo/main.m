/* Standalone ARM64 macOS app entry point:
 *   --self-test : runs headless offscreen Metal verification via NSBundle resources (no GUI)
 *   (default)   : opens polished native AppKit window showing actual Metal textures & controls
 * Original compiler demo only — zero game branding, zero checkout/Python/Wine dependency.
 */
#import <Cocoa/Cocoa.h>
#import "render_engine.h"

#include <stdio.h>
#include <string.h>

static NSString *resolve_resource_dir(void) {
    NSString *res = [[NSBundle mainBundle] resourcePath];
    if (res && [[NSFileManager defaultManager] fileExistsAtPath:[res stringByAppendingPathComponent:@"shaders_manifest.json"]]) {
        return res;
    }
    return @".";
}

static NSImage *rgba_to_image(const uint8_t *rgba, uint32_t w, uint32_t h) {
    if (!rgba) return nil;
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
        initWithBitmapDataPlanes:NULL pixelsWide:(NSInteger)w pixelsHigh:(NSInteger)h
                   bitsPerSample:8 samplesPerPixel:4 hasAlpha:YES isPlanar:NO
                  colorSpaceName:NSDeviceRGBColorSpace bytesPerRow:(NSInteger)(w * 4) bitsPerPixel:32];
    if (!rep) return nil;
    memcpy(rep.bitmapData, rgba, (size_t)w * (size_t)h * 4);
    NSImage *img = [[NSImage alloc] initWithSize:NSMakeSize(w, h)];
    [img addRepresentation:rep];
    return img;
}

@interface PixelView : NSView
@property (nonatomic, strong) NSImage *image;
@end

@implementation PixelView
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    [[NSColor colorWithCalibratedWhite:0.08 alpha:1.0] setFill];
    NSRectFill(self.bounds);
    if (self.image) {
        [NSGraphicsContext saveGraphicsState];
        [NSGraphicsContext currentContext].imageInterpolation = NSImageInterpolationNone;
        [self.image drawInRect:self.bounds fromRect:NSZeroRect operation:NSCompositingOperationSourceOver fraction:1.0];
        [NSGraphicsContext restoreGraphicsState];
    }
}
@end

@interface DemoAppDelegate : NSObject <NSApplicationDelegate>
@property (nonatomic, strong) NSWindow *window;
@property (nonatomic, strong) PixelView *renderView;
@property (nonatomic, strong) NSTextField *statusLabel;
@property (nonatomic, strong) NSTextField *detailLabel;
@property (nonatomic, strong) NSSegmentedControl *passPicker;
@property (nonatomic, strong) NSSegmentedControl *viewMode;
@property (nonatomic, assign) DemoSuiteResult suite;
@property (nonatomic, assign) BOOL hasSuite;
@end

@implementation DemoAppDelegate

- (void)applicationDidFinishLaunching:(NSNotification *)note {
    (void)note;
    NSRect frame = NSMakeRect(0, 0, 560, 560);
    NSWindowStyleMask style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable;
    self.window = [[NSWindow alloc] initWithContentRect:frame styleMask:style backing:NSBackingStoreBuffered defer:NO];
    self.window.title = @"ARM64 Render Test — Original Compiler Demo";
    self.window.appearance = [NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
    self.window.backgroundColor = [NSColor colorWithCalibratedRed:0.10 green:0.11 blue:0.13 alpha:1.0];

    NSView *cv = self.window.contentView;

    NSTextField *title = [NSTextField labelWithString:@"ARM64 Render Test"];
    title.font = [NSFont systemFontOfSize:20 weight:NSFontWeightSemibold];
    title.textColor = [NSColor whiteColor];
    title.frame = NSMakeRect(24, 514, 512, 28);
    [cv addSubview:title];

    NSTextField *subtitle = [NSTextField labelWithString:@"Original compiler demo: Win64 C → ARM64 Mach-O + HLSL → Metal (no game assets)"];
    subtitle.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightRegular];
    subtitle.textColor = [NSColor secondaryLabelColor];
    subtitle.frame = NSMakeRect(24, 492, 512, 18);
    [cv addSubview:subtitle];

    self.renderView = [[PixelView alloc] initWithFrame:NSMakeRect(120, 164, 320, 320)];
    self.renderView.wantsLayer = YES;
    self.renderView.layer.borderColor = [NSColor colorWithCalibratedWhite:0.28 alpha:1.0].CGColor;
    self.renderView.layer.borderWidth = 1.0;
    self.renderView.layer.cornerRadius = 6.0;
    [cv addSubview:self.renderView];

    self.passPicker = [NSSegmentedControl segmentedControlWithLabels:@[@"P0", @"P1", @"P2", @"P3", @"P4", @"P5"]
                                                        trackingMode:NSSegmentSwitchTrackingSelectOne
                                                              target:self action:@selector(updateSelection)];
    self.passPicker.selectedSegment = 0;
    self.passPicker.frame = NSMakeRect(24, 120, 310, 28);
    [cv addSubview:self.passPicker];

    self.viewMode = [NSSegmentedControl segmentedControlWithLabels:@[@"GPU Output", @"CPU Ref"]
                                                      trackingMode:NSSegmentSwitchTrackingSelectOne
                                                            target:self action:@selector(updateSelection)];
    self.viewMode.selectedSegment = 0;
    self.viewMode.frame = NSMakeRect(346, 120, 190, 28);
    [cv addSubview:self.viewMode];

    self.statusLabel = [NSTextField labelWithString:@"Ready"];
    self.statusLabel.font = [NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightMedium];
    self.statusLabel.textColor = [NSColor systemGreenColor];
    self.statusLabel.frame = NSMakeRect(24, 86, 512, 22);
    [cv addSubview:self.statusLabel];

    self.detailLabel = [NSTextField wrappingLabelWithString:@""];
    self.detailLabel.font = [NSFont monospacedSystemFontOfSize:10.5 weight:NSFontWeightRegular];
    self.detailLabel.textColor = [NSColor lightGrayColor];
    self.detailLabel.frame = NSMakeRect(24, 42, 512, 42);
    [cv addSubview:self.detailLabel];

    NSButton *rerun = [NSButton buttonWithTitle:@"Re-run Self-Test" target:self action:@selector(runAll)];
    rerun.bezelStyle = NSBezelStyleRounded;
    rerun.frame = NSMakeRect(24, 12, 150, 26);
    [cv addSubview:rerun];

    [self.window center];
    [self runAll];
    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)runAll {
    if (self.hasSuite) demo_free_suite(&_suite);
    demo_run_suite(resolve_resource_dir(), &_suite);
    self.hasSuite = YES;
    [self updateSelection];
}

- (void)updateSelection {
    if (!self.hasSuite) return;
    NSInteger idx = self.passPicker.selectedSegment;
    if (idx < 0 || idx >= DEMO_PASS_COUNT) idx = 0;
    const DemoPassResult *pr = &_suite.passes[idx];
    const uint8_t *buf = (self.viewMode.selectedSegment == 1) ? pr->ref_rgba : pr->gpu_rgba;
    self.renderView.image = rgba_to_image(buf, DEMO_TEX_W, DEMO_TEX_H);
    [self.renderView setNeedsDisplay:YES];

    BOOL ok = _suite.all_passed && pr->passed;
    self.statusLabel.textColor = ok ? [NSColor systemGreenColor] : [NSColor systemRedColor];
    self.statusLabel.stringValue = [NSString stringWithFormat:@"%s — %s  [suite: %d/%d pairs, self-test %d/%d]",
                                    pr->passed ? "PASS" : "FAIL", pr->name,
                                    _suite.distinct_pairs, _suite.total_pairs,
                                    _suite.self_tests_passed, _suite.self_tests_total];
    self.detailLabel.stringValue = [NSString stringWithFormat:@"%s\nDevice: %s  |  byte_diff=%u over_tol=%u max_err=%d(%c) [allow<=%d]\n%s",
                                    pr->description, _suite.device_name,
                                    pr->byte_diff_px, pr->over_tol_px, pr->max_err, pr->max_channel, pr->max_allow,
                                    _suite.bindings_summary];
}

- (void)applicationWillTerminate:(NSNotification *)note {
    (void)note;
    if (self.hasSuite) demo_free_suite(&_suite);
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    (void)sender;
    return YES;
}
@end

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            @autoreleasepool {
                DemoSuiteResult r;
                int rc = demo_run_suite(resolve_resource_dir(), &r);
                printf("ARM64 Render Test (--self-test)\n");
                printf("Metal device: %s\n", r.device_name[0] ? r.device_name : "(none)");
                printf("Reflected bindings: %s\n", r.bindings_summary);
                printf("Self-tests: %d/%d  |  Invalid-MSL rejected: %s  |  Distinct pairs: %d/%d\n",
                       r.self_tests_passed, r.self_tests_total,
                       r.invalid_msl_rejected ? "PASS" : "FAIL",
                       r.distinct_pairs, r.total_pairs);
                if (r.error_msg[0]) printf("ERROR: %s\n", r.error_msg);
                for (int p = 0; p < DEMO_PASS_COUNT; p++) {
                    const DemoPassResult *pr = &r.passes[p];
                    printf("  P%d %-22s: byte_diff=%4u over_tol=%u max_err=%d(%c) [allow<=%d] %s\n",
                           p, pr->name, pr->byte_diff_px, pr->over_tol_px,
                           pr->max_err, pr->max_channel ? pr->max_channel : '-', pr->max_allow,
                           pr->passed ? "PASS" : "FAIL");
                }
                demo_free_suite(&r);
                return rc;
            }
        }
    }
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        app.activationPolicy = NSApplicationActivationPolicyRegular;
        DemoAppDelegate *delegate = [[DemoAppDelegate alloc] init];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
