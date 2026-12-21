//go:build darwin && !nowebview

package window

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa
#import <Cocoa/Cocoa.h>

static void hdpAddItem(NSMenu *menu, NSString *title, SEL action, NSString *key, NSEventModifierFlags mods) {
	NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:title action:action keyEquivalent:key];
	item.keyEquivalentModifierMask = mods;
	[menu addItem:item];
}

// hdpInstallEditMenu gives the application a main menu: an application
// menu whose Close Window (Command-W) and Quit (Command-Q) both close the
// window with performClose:, so the program's own exit runs as it does for
// the close button, and an Edit menu whose items send the standard
// responder actions, so the key equivalents reach the focused text field
// in the webview.
static void hdpInstallEditMenu(void) {
	@autoreleasepool {
		NSApplication *app = [NSApplication sharedApplication];
		NSMenu *main = [[NSMenu alloc] initWithTitle:@""];
		NSMenuItem *appItem = [[NSMenuItem alloc] initWithTitle:@"" action:nil keyEquivalent:@""];
		NSMenu *appMenu = [[NSMenu alloc] initWithTitle:@""];
		hdpAddItem(appMenu, @"Close Window", @selector(performClose:), @"w", NSEventModifierFlagCommand);
		[appMenu addItem:[NSMenuItem separatorItem]];
		hdpAddItem(appMenu, @"Quit HyperDrop Server Management", @selector(performClose:), @"q", NSEventModifierFlagCommand);
		appItem.submenu = appMenu;
		[main addItem:appItem];

		NSMenuItem *editItem = [[NSMenuItem alloc] initWithTitle:@"Edit" action:nil keyEquivalent:@""];
		NSMenu *edit = [[NSMenu alloc] initWithTitle:@"Edit"];
		hdpAddItem(edit, @"Undo", @selector(undo:), @"z", NSEventModifierFlagCommand);
		hdpAddItem(edit, @"Redo", @selector(redo:), @"z", NSEventModifierFlagCommand | NSEventModifierFlagShift);
		[edit addItem:[NSMenuItem separatorItem]];
		hdpAddItem(edit, @"Cut", @selector(cut:), @"x", NSEventModifierFlagCommand);
		hdpAddItem(edit, @"Copy", @selector(copy:), @"c", NSEventModifierFlagCommand);
		hdpAddItem(edit, @"Paste", @selector(paste:), @"v", NSEventModifierFlagCommand);
		hdpAddItem(edit, @"Select All", @selector(selectAll:), @"a", NSEventModifierFlagCommand);
		editItem.submenu = edit;
		[main addItem:editItem];

		app.mainMenu = main;
	}
}
*/
import "C"

// installEditMenu installs the main menu with its Edit menu. It runs on the
// main thread after the webview has created the application.
func installEditMenu() { C.hdpInstallEditMenu() }
