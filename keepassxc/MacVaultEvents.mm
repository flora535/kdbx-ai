#import <AppKit/AppKit.h>
#include "MacVaultEvents.h"
#include <atomic>

// The broker is a synchronous command-line service with no NSApplication loop.
// Queue invalidation; a notification must never destroy a borrowed ChildSession.
struct MacVaultEvents::Observers {
    std::shared_ptr<std::atomic<bool>> pending = std::make_shared<std::atomic<bool>>(false);
    id lock, sleep, wake, resign;
};

MacVaultEvents::MacVaultEvents() : observers(new Observers) {
    @autoreleasepool {
        auto* state = observers.get();
        auto pending = state->pending;
        auto invalidate = ^(NSNotification*) { pending->store(true); };
        NSNotificationCenter* workspace = [[NSWorkspace sharedWorkspace] notificationCenter];
        state->sleep = [workspace addObserverForName:NSWorkspaceWillSleepNotification object:nil queue:nil usingBlock:invalidate];
        state->wake = [workspace addObserverForName:NSWorkspaceDidWakeNotification object:nil queue:nil usingBlock:invalidate];
        state->resign = [workspace addObserverForName:NSWorkspaceSessionDidResignActiveNotification object:nil queue:nil usingBlock:invalidate];
        state->lock = [[NSDistributedNotificationCenter defaultCenter]
            addObserverForName:@"com.apple.screenIsLocked" object:nil queue:nil usingBlock:invalidate];
    }
}

MacVaultEvents::~MacVaultEvents() {
    @autoreleasepool {
        NSNotificationCenter* workspace = [[NSWorkspace sharedWorkspace] notificationCenter];
        [workspace removeObserver:observers->sleep];
        [workspace removeObserver:observers->wake];
        [workspace removeObserver:observers->resign];
        [[NSDistributedNotificationCenter defaultCenter] removeObserver:observers->lock];
    }
}

bool MacVaultEvents::takeRelease() {
    @autoreleasepool {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.001, false);
        return observers->pending->exchange(false);
    }
}
