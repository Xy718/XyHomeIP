#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <WebKit/WebKit.h>
#import <NetworkExtension/NetworkExtension.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static uint16_t g_control_port = 0;
static NSString *g_api_token = @"";

static char *xy_dup_nsstring(NSString *str) {
    if (!str) return NULL;
    const char *utf8 = str.UTF8String;
    if (!utf8) return NULL;
    return strdup(utf8);
}

static void xy_write_err(char *err_buf, size_t err_cap, NSString *msg) {
    if (!err_buf || err_cap == 0) return;
    const char *utf8 = msg ? msg.UTF8String : "unknown error";
    if (!utf8) utf8 = "unknown error";
    strlcpy(err_buf, utf8, err_cap);
}

void xy_ios_free_string(char *s) {
    if (s) {
        free(s);
    }
}

char *xy_ios_shared_data_dir(void) {
    @autoreleasepool {
        NSString *groupID = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"XyAppGroupIdentifier"];
        if (groupID.length == 0) {
            groupID = @"group.app.xyhomeip.ios";
        }
        NSURL *groupURL = [[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:groupID];
        if (groupURL) {
            NSString *dir = [[groupURL path] stringByAppendingPathComponent:@"XyHomeIP"];
            [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
            return xy_dup_nsstring(dir);
        }
        NSArray<NSString *> *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        NSString *base = docs.firstObject ?: NSTemporaryDirectory();
        NSString *fallback = [base stringByAppendingPathComponent:@"XyHomeIP"];
        [[NSFileManager defaultManager] createDirectoryAtPath:fallback withIntermediateDirectories:YES attributes:nil error:nil];
        return xy_dup_nsstring(fallback);
    }
}

char *xy_ios_bundled_ui_dir(void) {
    @autoreleasepool {
        NSString *resPath = [[NSBundle mainBundle] resourcePath];
        if (!resPath) return NULL;
        NSString *uiDir = [resPath stringByAppendingPathComponent:@"ui_dist"];
        BOOL isDir = NO;
        if ([[NSFileManager defaultManager] fileExistsAtPath:uiDir isDirectory:&isDir] && isDir) {
            return xy_dup_nsstring(uiDir);
        }
        return NULL;
    }
}

static NSString *xy_tunnel_bundle_id(void) {
    NSString *mainID = [[NSBundle mainBundle] bundleIdentifier];
    if (mainID.length == 0) {
        mainID = @"app.xyhomeip.ios";
    }
    return [NSString stringWithFormat:@"%@.tunnel", mainID];
}

static NETunnelProviderManager *xy_find_matching_manager(NSArray<NETunnelProviderManager *> *managers) {
    NSString *expectedID = xy_tunnel_bundle_id();
    for (NETunnelProviderManager *mgr in managers) {
        if ([mgr.protocolConfiguration isKindOfClass:[NETunnelProviderProtocol class]]) {
            NETunnelProviderProtocol *proto = (NETunnelProviderProtocol *)mgr.protocolConfiguration;
            if ([proto.providerBundleIdentifier isEqualToString:expectedID]) {
                return mgr;
            }
        }
    }
    return managers.firstObject;
}

static NETunnelProviderManager *xy_load_manager_sync(NSError **outError) {
    __block NETunnelProviderManager *found = nil;
    __block NSError *loadErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETunnelProviderManager *> * _Nullable managers, NSError * _Nullable error) {
        loadErr = error;
        if (managers.count > 0) {
            found = xy_find_matching_manager(managers);
        }
        dispatch_semaphore_signal(sem);
    }];
    if ([NSThread isMainThread]) {
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:1.5];
        while (dispatch_semaphore_wait(sem, DISPATCH_TIME_NOW) != 0 && [deadline timeIntervalSinceNow] > 0) {
            [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.02]];
        }
    } else {
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)));
    }
    if (outError) *outError = loadErr;
    return found;
}

int xy_ios_vpn_connection_state(int *out_perm_ready) {
    @autoreleasepool {
        NSError *err = nil;
        NETunnelProviderManager *mgr = xy_load_manager_sync(&err);
        if (out_perm_ready) {
            *out_perm_ready = (mgr != nil && mgr.isEnabled && err == nil) ? 1 : 0;
        }
        if (!mgr) return 0;
        NEVPNStatus st = mgr.connection.status;
        if (st == NEVPNStatusConnected || st == NEVPNStatusConnecting || st == NEVPNStatusReasserting) {
            return 1;
        }
        return 0;
    }
}

int xy_ios_vpn_request_permission(char *err_buf, size_t err_cap) {
    @autoreleasepool {
        NSError *loadErr = nil;
        NETunnelProviderManager *mgr = xy_load_manager_sync(&loadErr);
        if (!mgr) {
            mgr = [[NETunnelProviderManager alloc] init];
        }
        NETunnelProviderProtocol *proto = [[NETunnelProviderProtocol alloc] init];
        proto.providerBundleIdentifier = xy_tunnel_bundle_id();
        proto.serverAddress = @"XyHomeIP Split Tunnel";
        mgr.protocolConfiguration = proto;
        mgr.localizedDescription = @"XyHomeIP";
        mgr.enabled = YES;

        __block NSError *saveErr = nil;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        [mgr saveToPreferencesWithCompletionHandler:^(NSError * _Nullable error) {
            saveErr = error;
            dispatch_semaphore_signal(sem);
        }];
        if ([NSThread isMainThread]) {
            NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:15.0];
            while (dispatch_semaphore_wait(sem, DISPATCH_TIME_NOW) != 0 && [deadline timeIntervalSinceNow] > 0) {
                [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.03]];
            }
        } else {
            dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(15.0 * NSEC_PER_SEC)));
        }
        if (saveErr) {
            xy_write_err(err_buf, err_cap, saveErr.localizedDescription);
            return -1;
        }
        return 0;
    }
}

int xy_ios_vpn_reconcile(int should_run, char *err_buf, size_t err_cap) {
    @autoreleasepool {
        NSError *loadErr = nil;
        NETunnelProviderManager *mgr = xy_load_manager_sync(&loadErr);
        if (!should_run) {
            if (mgr && mgr.connection.status != NEVPNStatusDisconnected && mgr.connection.status != NEVPNStatusInvalid) {
                [mgr.connection stopVPNTunnel];
            }
            return 0;
        }

        if (!mgr) {
            mgr = [[NETunnelProviderManager alloc] init];
        }
        NETunnelProviderProtocol *proto = [[NETunnelProviderProtocol alloc] init];
        proto.providerBundleIdentifier = xy_tunnel_bundle_id();
        proto.serverAddress = @"XyHomeIP Split Tunnel";
        mgr.protocolConfiguration = proto;
        mgr.localizedDescription = @"XyHomeIP";
        mgr.enabled = YES;

        __block NSError *saveErr = nil;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        [mgr saveToPreferencesWithCompletionHandler:^(NSError * _Nullable error) {
            if (error) {
                saveErr = error;
                dispatch_semaphore_signal(sem);
                return;
            }
            [mgr loadFromPreferencesWithCompletionHandler:^(NSError * _Nullable reloadErr) {
                saveErr = reloadErr;
                dispatch_semaphore_signal(sem);
            }];
        }];
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10.0 * NSEC_PER_SEC)));
        if (saveErr) {
            xy_write_err(err_buf, err_cap, saveErr.localizedDescription);
            return -1;
        }

        NEVPNStatus st = mgr.connection.status;
        if (st == NEVPNStatusConnected && [mgr.connection isKindOfClass:[NETunnelProviderSession class]]) {
            NETunnelProviderSession *sess = (NETunnelProviderSession *)mgr.connection;
            NSData *msg = [@"{\"op\":\"reload\"}" dataUsingEncoding:NSUTF8StringEncoding];
            NSError *ipcErr = nil;
            [sess sendProviderMessage:msg returnError:&ipcErr responseHandler:^(NSData * _Nullable responseData) {
                (void)responseData;
            }];
            if (ipcErr) {
                xy_write_err(err_buf, err_cap, ipcErr.localizedDescription);
                return -1;
            }
            return 0;
        }

        if (st != NEVPNStatusConnecting && st != NEVPNStatusReasserting) {
            NSError *startErr = nil;
            BOOL started = [mgr.connection startVPNTunnelWithOptions:nil andReturnError:&startErr];
            if (!started || startErr) {
                xy_write_err(err_buf, err_cap, startErr.localizedDescription ?: @"无法拉起 PacketTunnel 会话");
                return -1;
            }
        }
        return 0;
    }
}

char *xy_ios_vpn_query_ipc(const char *req_json) {
    @autoreleasepool {
        if (!req_json) return NULL;
        NSError *loadErr = nil;
        NETunnelProviderManager *mgr = xy_load_manager_sync(&loadErr);
        if (!mgr || mgr.connection.status != NEVPNStatusConnected) {
            return NULL;
        }
        if (![mgr.connection isKindOfClass:[NETunnelProviderSession class]]) {
            return NULL;
        }
        NETunnelProviderSession *sess = (NETunnelProviderSession *)mgr.connection;
        NSData *reqData = [NSData dataWithBytes:req_json length:strlen(req_json)];
        __block NSData *respData = nil;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        NSError *sendErr = nil;
        BOOL ok = [sess sendProviderMessage:reqData returnError:&sendErr responseHandler:^(NSData * _Nullable responseData) {
            respData = responseData;
            dispatch_semaphore_signal(sem);
        }];
        if (!ok || sendErr) {
            return NULL;
        }
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.6 * NSEC_PER_SEC)));
        if (!respData || respData.length == 0) {
            return NULL;
        }
        NSString *respStr = [[NSString alloc] initWithData:respData encoding:NSUTF8StringEncoding];
        return xy_dup_nsstring(respStr);
    }
}

@interface XyRootViewController : UIViewController <WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler>
@property (strong, nonatomic) WKWebView *webView;
@end

@implementation XyRootViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.04 green:0.05 blue:0.08 alpha:1.0];

    WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
    WKUserContentController *ucc = [[WKUserContentController alloc] init];

    NSString *escapedToken = [g_api_token stringByReplacingOccurrencesOfString:@"\\" withString:@"\\\\"];
    escapedToken = [escapedToken stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""];
    NSString *bootJS = [NSString stringWithFormat:
        @"window.__XYHOMEIP_TOKEN__ = \"%@\";\n"
        @"window.__XYHOMEIP_IOS_SHELL__ = true;\n",
        escapedToken];
    WKUserScript *script = [[WKUserScript alloc] initWithSource:bootJS
                                                  injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                                               forMainFrameOnly:YES];
    [ucc addUserScript:script];
    [ucc addScriptMessageHandler:self name:@"nativeBridge"];
    cfg.userContentController = ucc;
    cfg.allowsInlineMediaPlayback = YES;

    self.webView = [[WKWebView alloc] initWithFrame:self.view.bounds configuration:cfg];
    self.webView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    self.webView.navigationDelegate = self;
    self.webView.UIDelegate = self;
    self.webView.opaque = NO;
    self.webView.backgroundColor = self.view.backgroundColor;
    self.webView.scrollView.backgroundColor = self.view.backgroundColor;
    self.webView.scrollView.contentInsetAdjustmentBehavior = UIScrollViewContentInsetAdjustmentNever;
    self.webView.scrollView.bounces = NO;
    self.webView.scrollView.showsHorizontalScrollIndicator = NO;
    if (@available(iOS 16.4, *)) {
        self.webView.inspectable = YES;
    }

    [self.view addSubview:self.webView];
    [self loadControlPlaneUI];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(handleWillEnterForeground)
                                                 name:UIApplicationWillEnterForegroundNotification
                                               object:nil];
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)loadControlPlaneUI {
    NSString *urlStr = [NSString stringWithFormat:@"http://127.0.0.1:%u/", (unsigned int)g_control_port];
    NSURL *url = [NSURL URLWithString:urlStr];
    if (url) {
        NSURLRequest *req = [NSURLRequest requestWithURL:url
                                             cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                         timeoutInterval:15.0];
        [self.webView loadRequest:req];
    }
}

- (void)handleWillEnterForeground {
    if (!self.webView.URL) {
        [self loadControlPlaneUI];
        return;
    }
    [self.webView evaluateJavaScript:@"window.dispatchEvent(new Event('focus'));" completionHandler:nil];
}

- (void)webViewWebContentProcessDidTerminate:(WKWebView *)webView {
    [webView reload];
}

- (WKWebView *)webView:(WKWebView *)webView
createWebViewWithConfiguration:(WKWebViewConfiguration *)configuration
   forNavigationAction:(WKNavigationAction *)navigationAction
        windowFeatures:(WKWindowFeatures *)windowFeatures {
    NSURL *targetURL = navigationAction.request.URL;
    if (targetURL && ![targetURL.host isEqualToString:@"127.0.0.1"]) {
        [[UIApplication sharedApplication] openURL:targetURL options:@{} completionHandler:nil];
    }
    return nil;
}

- (void)userContentController:(WKUserContentController *)userContentController
      didReceiveScriptMessage:(WKScriptMessage *)message {
    if (![message.name isEqualToString:@"nativeBridge"]) return;
    if (![message.body isKindOfClass:[NSDictionary class]]) return;
    NSDictionary *payload = (NSDictionary *)message.body;
    NSString *action = [payload[@"action"] isKindOfClass:[NSString class]] ? payload[@"action"] : @"";

    if ([action isEqualToString:@"openExternalURL"]) {
        NSString *urlStr = [payload[@"url"] isKindOfClass:[NSString class]] ? payload[@"url"] : @"";
        NSURL *url = [NSURL URLWithString:urlStr];
        if (url) {
            [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:nil];
        }
    } else if ([action isEqualToString:@"copyText"]) {
        NSString *text = [payload[@"text"] isKindOfClass:[NSString class]] ? payload[@"text"] : @"";
        if (text.length > 0) {
            [UIPasteboard generalPasteboard].string = text;
        }
    } else if ([action isEqualToString:@"clearWebCache"]) {
        NSSet *types = [WKWebsiteDataStore allWebsiteDataTypes];
        NSDate *since = [NSDate dateWithTimeIntervalSince1970:0];
        __weak typeof(self) weakSelf = self;
        [[WKWebsiteDataStore defaultDataStore] removeDataOfTypes:types modifiedSince:since completionHandler:^{
            [weakSelf.webView reload];
        }];
    } else if ([action isEqualToString:@"setAppearance"] || [action isEqualToString:@"setTheme"]) {
        NSString *theme = @"";
        if ([payload[@"mode"] isKindOfClass:[NSString class]]) {
            theme = payload[@"mode"];
        } else if ([payload[@"theme"] isKindOfClass:[NSString class]]) {
            theme = payload[@"theme"];
        } else if ([payload[@"dark"] isKindOfClass:[NSNumber class]]) {
            theme = [payload[@"dark"] boolValue] ? @"dark" : @"light";
        }
        UIWindow *win = self.view.window;
        if (win) {
            if ([theme isEqualToString:@"dark"]) {
                win.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
            } else if ([theme isEqualToString:@"light"]) {
                win.overrideUserInterfaceStyle = UIUserInterfaceStyleLight;
            } else {
                win.overrideUserInterfaceStyle = UIUserInterfaceStyleUnspecified;
            }
        }
    }
}

@end

@interface XyAppDelegate : UIResponder <UIApplicationDelegate>
@property (strong, nonatomic) UIWindow *window;
@end

@implementation XyAppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    self.window.rootViewController = [[XyRootViewController alloc] init];
    [self.window makeKeyAndVisible];
    return YES;
}

@end

int xy_ios_run_uikit_app(uint16_t port, const char *token) {
    @autoreleasepool {
        g_control_port = port;
        if (token) {
            g_api_token = [NSString stringWithUTF8String:token] ?: @"";
        }
        char *argv[] = { "XyHomeIP", NULL };
        return UIApplicationMain(1, argv, nil, NSStringFromClass([XyAppDelegate class]));
    }
}
