//go:build darwin && !nowebview

// The Objective-C half of urlevents_darwin.go. It lives in its own file
// because a cgo preamble is compiled into every object that includes the
// exported-function header, and a class defined there is defined twice.

#import <Cocoa/Cocoa.h>
#include <stdlib.h>

extern void hdpGoURL(char *url);

@interface HDPURLHandler : NSObject
- (void)handleGetURL:(NSAppleEventDescriptor *)event withReply:(NSAppleEventDescriptor *)reply;
- (void)install;
@end

@implementation HDPURLHandler
- (void)handleGetURL:(NSAppleEventDescriptor *)event withReply:(NSAppleEventDescriptor *)reply {
	NSString *s = [[event paramDescriptorForKeyword:keyDirectObject] stringValue];
	if (s) hdpGoURL(strdup([s UTF8String]));
}
- (void)install {
	[[NSAppleEventManager sharedAppleEventManager] setEventHandler:self
		andSelector:@selector(handleGetURL:withReply:)
		forEventClass:kInternetEventClass andEventID:kAEGetURL];
}
- (void)willFinishLaunching:(NSNotification *)note {
	[self install];
}
@end

static HDPURLHandler *hdpHandler;

// hdpInstallURLHandler routes kAEGetURL to hdpGoURL. It installs the
// handler at once and again when the application is about to finish
// launching, the point where AppKit has set up its own Apple Event
// handlers and before it dispatches the event that launched the app.
void hdpInstallURLHandler(void) {
	@autoreleasepool {
		if (hdpHandler) return;
		[NSApplication sharedApplication];
		hdpHandler = [HDPURLHandler new];
		[hdpHandler install];
		[[NSNotificationCenter defaultCenter] addObserver:hdpHandler
			selector:@selector(willFinishLaunching:)
			name:NSApplicationWillFinishLaunchingNotification object:nil];
	}
}

// hdpActivate brings the application and its window forward on the main
// thread; a minimized window is restored first.
void hdpActivate(void) {
	dispatch_async(dispatch_get_main_queue(), ^{
		@autoreleasepool {
			if (!NSApp) return;
			[NSApp activate];
			for (NSWindow *w in [NSApp windows]) {
				if (!w.visible && !w.miniaturized) continue;
				if (w.miniaturized) [w deminiaturize:nil];
				[w makeKeyAndOrderFront:nil];
				break;
			}
		}
	});
}

// hdpCanOpen reports whether LaunchServices names an app for scheme://.
int hdpCanOpen(const char *scheme) {
	@autoreleasepool {
		NSString *s = [NSString stringWithFormat:@"%s://x", scheme];
		NSURL *u = [NSURL URLWithString:s];
		if (!u) return 0;
		return [[NSWorkspace sharedWorkspace] URLForApplicationToOpenURL:u] != nil;
	}
}
