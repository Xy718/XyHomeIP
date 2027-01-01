#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#include <sys/socket.h>

typedef void (*xy_write_packet_fn)(void *ctx, const uint8_t *data, size_t len, int af);

extern char *xy_tunnel_prepare_settings(const char *data_dir);
extern void *xy_tunnel_start(const char *data_dir, void *cb_ctx, xy_write_packet_fn write_cb);
extern int xy_tunnel_push_packet(void *handle, const uint8_t *data, size_t len);
extern char *xy_tunnel_ipc(void *handle, const char *req_json);
extern void xy_tunnel_stop(void *handle);
extern void xy_tunnel_free_string(char *s);

@interface PacketTunnelProvider : NEPacketTunnelProvider
@property (assign, nonatomic) void *rustSession;
@property (assign, nonatomic) BOOL stopping;
@end

static void xy_objc_egress_trampoline(void *ctx, const uint8_t *data, size_t len, int af) {
    if (!ctx || !data || len == 0) return;
    PacketTunnelProvider *provider = (__bridge PacketTunnelProvider *)ctx;
    if (provider.stopping) return;
    NSData *pkt = [NSData dataWithBytes:data length:len];
    NSNumber *proto = @(af);
    [provider.packetFlow writePackets:@[pkt] withProtocols:@[proto]];
}

@implementation PacketTunnelProvider

- (NSString *)sharedDataDirectoryPath {
    NSString *groupID = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"XyAppGroupIdentifier"];
    if (groupID.length == 0) {
        groupID = @"group.app.xyhomeip.ios";
    }
    NSURL *groupURL = [[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:groupID];
    if (groupURL) {
        NSString *dir = [[groupURL path] stringByAppendingPathComponent:@"XyHomeIP"];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        return dir;
    }
    NSArray<NSString *> *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *fallback = [docs.firstObject ?: NSTemporaryDirectory() stringByAppendingPathComponent:@"XyHomeIP"];
    [[NSFileManager defaultManager] createDirectoryAtPath:fallback withIntermediateDirectories:YES attributes:nil error:nil];
    return fallback;
}

- (void)startTunnelWithOptions:(NSDictionary<NSString *,NSObject *> *)options
             completionHandler:(void (^)(NSError * _Nullable))completionHandler {
    self.stopping = NO;
    NSString *dataDir = [self sharedDataDirectoryPath];
    char *rawSpec = xy_tunnel_prepare_settings(dataDir.UTF8String);
    if (!rawSpec) {
        completionHandler([NSError errorWithDomain:@"app.xyhomeip.ios.tunnel"
                                              code:1001
                                          userInfo:@{NSLocalizedDescriptionKey: @"无法初始化隧道网络配置"}]);
        return;
    }
    NSData *specData = [NSData dataWithBytes:rawSpec length:strlen(rawSpec)];
    xy_tunnel_free_string(rawSpec);

    NSDictionary *spec = [NSJSONSerialization JSONObjectWithData:specData options:0 error:nil];
    if (![spec isKindOfClass:[NSDictionary class]] || spec[@"error"] != nil) {
        NSString *errMsg = [spec[@"error"] isKindOfClass:[NSString class]] ? spec[@"error"] : @"隧道配置校验失败";
        completionHandler([NSError errorWithDomain:@"app.xyhomeip.ios.tunnel"
                                              code:1002
                                          userInfo:@{NSLocalizedDescriptionKey: errMsg}]);
        return;
    }

    NSString *remoteAddr = spec[@"tunnel_remote_address"] ?: @"198.51.100.2";
    NSString *v4Addr = spec[@"ipv4_address"] ?: @"198.51.100.1";
    NSString *v4Mask = spec[@"ipv4_subnet_mask"] ?: @"255.255.255.252";
    NSNumber *mtuNum = spec[@"mtu"] ?: @(1400);

    NEPacketTunnelNetworkSettings *settings = [[NEPacketTunnelNetworkSettings alloc] initWithTunnelRemoteAddress:remoteAddr];
    settings.MTU = mtuNum;

    NEIPv4Settings *ipv4 = [[NEIPv4Settings alloc] initWithAddresses:@[v4Addr] subnetMasks:@[v4Mask]];
    NSMutableArray<NEIPv4Route *> *incRoutes = [NSMutableArray array];
    for (NSDictionary *r in (NSArray *)spec[@"included_routes"]) {
        NSString *dst = r[@"destination"];
        NSString *msk = r[@"subnet_mask"];
        if (dst.length > 0 && msk.length > 0) {
            [incRoutes addObject:[[NEIPv4Route alloc] initWithDestinationAddress:dst subnetMask:msk]];
        }
    }
    ipv4.includedRoutes = incRoutes.count > 0 ? incRoutes : @[[NEIPv4Route defaultRoute]];

    NSMutableArray<NEIPv4Route *> *excRoutes = [NSMutableArray array];
    for (NSDictionary *r in (NSArray *)spec[@"excluded_routes"]) {
        NSString *dst = r[@"destination"];
        NSString *msk = r[@"subnet_mask"];
        if (dst.length > 0 && msk.length > 0) {
            [excRoutes addObject:[[NEIPv4Route alloc] initWithDestinationAddress:dst subnetMask:msk]];
        }
    }
    ipv4.excludedRoutes = excRoutes;
    settings.IPv4Settings = ipv4;

    NSArray<NSString *> *dnsServers = [spec[@"dns_servers"] isKindOfClass:[NSArray class]]
        ? spec[@"dns_servers"]
        : @[@"198.51.100.2"];
    NEDNSSettings *dns = [[NEDNSSettings alloc] initWithServers:dnsServers];
    dns.matchDomains = @[@""];
    settings.DNSSettings = dns;

    __weak typeof(self) weakSelf = self;
    [self setTunnelNetworkSettings:settings completionHandler:^(NSError * _Nullable error) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) return;
        if (error) {
            completionHandler(error);
            return;
        }
        void *sess = xy_tunnel_start(dataDir.UTF8String, (__bridge void *)strongSelf, xy_objc_egress_trampoline);
        if (!sess) {
            completionHandler([NSError errorWithDomain:@"app.xyhomeip.ios.tunnel"
                                                  code:1003
                                              userInfo:@{NSLocalizedDescriptionKey: @"Rust 隧道数据面启动失败"}]);
            return;
        }
        strongSelf.rustSession = sess;
        [strongSelf pumpInboundPackets];
        completionHandler(nil);
    }];
}

- (void)pumpInboundPackets {
    if (self.stopping || !self.rustSession) return;
    __weak typeof(self) weakSelf = self;
    [self.packetFlow readPacketsWithCompletionHandler:^(NSArray<NSData *> *packets, NSArray<NSNumber *> *protocols) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf || strongSelf.stopping || !strongSelf.rustSession) return;
        void *sess = strongSelf.rustSession;
        NSUInteger count = packets.count;
        for (NSUInteger i = 0; i < count; i++) {
            NSData *pkt = packets[i];
            if (pkt.length > 0) {
                xy_tunnel_push_packet(sess, (const uint8_t *)pkt.bytes, pkt.length);
            }
        }
        [strongSelf pumpInboundPackets];
    }];
}

- (void)stopTunnelWithReason:(NEProviderStopReason)reason completionHandler:(void (^)(void))completionHandler {
    self.stopping = YES;
    void *sess = self.rustSession;
    self.rustSession = NULL;
    if (sess) {
        xy_tunnel_stop(sess);
    }
    completionHandler();
}

- (void)handleAppMessage:(NSData *)messageData completionHandler:(void (^)(NSData * _Nullable))completionHandler {
    if (!self.rustSession) {
        if (completionHandler) {
            completionHandler([@"{\"running\":false,\"tun_active\":false}" dataUsingEncoding:NSUTF8StringEncoding]);
        }
        return;
    }
    NSString *reqStr = [[NSString alloc] initWithData:messageData encoding:NSUTF8StringEncoding] ?: @"{}";
    char *respRaw = xy_tunnel_ipc(self.rustSession, reqStr.UTF8String);
    NSData *respData = nil;
    if (respRaw) {
        respData = [NSData dataWithBytes:respRaw length:strlen(respRaw)];
        xy_tunnel_free_string(respRaw);
    }
    if (completionHandler) {
        completionHandler(respData);
    }
}

@end
