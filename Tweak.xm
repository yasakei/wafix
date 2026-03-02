/* 
*  Created by yasakei
*  Enhanced to bypass server-side version checks
*/

#import <objc/runtime.h>
#import <objc/message.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#include <spawn.h>
#include <sys/wait.h>
#import <sys/sysctl.h>

// ---- Spoofed version ----
static NSString *const kSpoofedVersionStr = @"2.25.5.82";
static NSString *const kSpoofedShortVersion = @"25.5.82";
static const uint32_t kVerPrimary   = 2;
static const uint32_t kVerSecondary = 25;
static const uint32_t kVerTertiary  = 5;
static const uint32_t kVerQuaternary = 82;

// ---- Spoofed iOS version & device ----
static NSString *const kSpoofediOSVersion = @"17.7.2";
static NSString *const kSpoofedDeviceUA = @"iPhone_X";

// ---- Logging ----
static NSString *BWALogPath = nil;
static NSDateFormatter *BWADateFmt = nil;
static dispatch_queue_t BWALogQueue = nil;
extern char **environ;
static const void *BWAIsFallbackSessionKey = &BWAIsFallbackSessionKey;
static const void *BWADelegateProxyKey = &BWADelegateProxyKey;

static void BWAEnsureLogSetup(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString *logDir = @"/var/mobile/Documents/BlockWAUpdates";
        [[NSFileManager defaultManager] createDirectoryAtPath:logDir withIntermediateDirectories:YES attributes:nil error:nil];
        BWALogPath = [logDir stringByAppendingPathComponent:@"whatsapp.log"];
        [@"" writeToFile:BWALogPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        BWADateFmt = [[NSDateFormatter alloc] init];
        [BWADateFmt setDateFormat:@"yyyy-MM-dd HH:mm:ss.SSS"];
        BWALogQueue = dispatch_queue_create("com.blockwaupdates.log", DISPATCH_QUEUE_SERIAL);
    });
}

static void BWALog(NSString *fmt, ...) {
    BWAEnsureLogSetup();
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    NSString *timestamp = [BWADateFmt stringFromDate:[NSDate date]];
    NSString *line = [NSString stringWithFormat:@"[%@] %@\n", timestamp, msg];
    dispatch_async(BWALogQueue, ^{
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:BWALogPath];
        [fh seekToEndOfFile];
        [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    });
}

static void BWALogStack(NSString *tag) {
    NSArray<NSString *> *stack = [NSThread callStackSymbols];
    if (stack.count == 0) return;
    NSUInteger limit = MIN((NSUInteger)12, stack.count);
    NSArray<NSString *> *slice = [stack subarrayWithRange:NSMakeRange(0, limit)];
    NSString *joined = [slice componentsJoinedByString:@" | "];
    BWALog(@"[Stack %@] %@", tag ?: @"?", joined);
}

static NSString *BWAStringFromServerTrust(SecTrustRef trust) {
    if (!trust) return @"";
    CFIndex count = SecTrustGetCertificateCount(trust);
    if (count <= 0) return @"";
    NSMutableArray *subjects = [NSMutableArray array];
    for (CFIndex idx = 0; idx < count; idx++) {
        SecCertificateRef cert = SecTrustGetCertificateAtIndex(trust, idx);
        if (!cert) continue;
        CFStringRef summary = SecCertificateCopySubjectSummary(cert);
        if (summary) {
            [subjects addObject:(__bridge NSString *)summary];
            CFRelease(summary);
        }
    }
    return [subjects componentsJoinedByString:@" -> "];
}

static void BWALogChallengeDetails(NSString *tag, NSURLAuthenticationChallenge *challenge) {
    if (!challenge) return;
    NSURLProtectionSpace *space = challenge.protectionSpace;
    NSString *host = space.host ?: @"?";
    NSInteger port = space.port;
    NSString *method = space.authenticationMethod ?: @"?";
    NSString *trustSummary = BWAStringFromServerTrust(space.serverTrust);
    BWALog(@"[TLS] %@ host:%@:%ld method:%@ failures:%ld trust:%@", tag ?: @"challenge", host, (long)port, method, (long)challenge.previousFailureCount, trustSummary.length ? trustSummary : @"<none>");
}

static NSString *BWAIntervalDescription(NSDate *start, NSDate *end) {
    if (!start || !end) return @"n/a";
    NSTimeInterval delta = [end timeIntervalSinceDate:start];
    if (delta < 0) delta = 0;
    return [NSString stringWithFormat:@"%.3fs", delta];
}

static void BWALogTaskMetrics(NSURLSessionTaskMetrics *metrics) {
    if (!metrics) return;
    for (NSURLSessionTaskTransactionMetrics *txn in metrics.transactionMetrics) {
        NSURL *url = txn.request.URL;
        NSString *proto = txn.networkProtocolName ?: @"?";
        NSString *secure = BWAIntervalDescription(txn.secureConnectionStartDate, txn.secureConnectionEndDate);
        NSString *connect = BWAIntervalDescription(txn.connectStartDate, txn.connectEndDate);
        NSString *request = BWAIntervalDescription(txn.requestStartDate, txn.responseStartDate);
        NSString *response = BWAIntervalDescription(txn.responseStartDate, txn.responseEndDate);
        BWALog(@"[Metrics] %@ proto:%@ connect:%@ tls:%@ request:%@ response:%@", url.absoluteString, proto, connect, secure, request, response);
    }
}

// ---- UA spoofing helper ----
static NSString *BWASpoofUserAgent(NSString *ua) {
    if (!ua) return ua;
    NSMutableString *r = [ua mutableCopy];
    NSRange waR = [r rangeOfString:@"WhatsApp/"];
    if (waR.location != NSNotFound) {
        NSUInteger s = waR.location + waR.length;
        NSRange sp = [r rangeOfString:@" " options:0 range:NSMakeRange(s, r.length - s)];
        NSUInteger e = (sp.location != NSNotFound) ? sp.location : r.length;
        [r replaceCharactersInRange:NSMakeRange(s, e - s) withString:kSpoofedVersionStr];
    }
    NSRange iosR = [r rangeOfString:@"iOS/"];
    if (iosR.location != NSNotFound) {
        NSUInteger s = iosR.location + iosR.length;
        NSRange sp = [r rangeOfString:@" " options:0 range:NSMakeRange(s, r.length - s)];
        NSUInteger e = (sp.location != NSNotFound) ? sp.location : r.length;
        [r replaceCharactersInRange:NSMakeRange(s, e - s) withString:kSpoofediOSVersion];
    }
    NSRange devR = [r rangeOfString:@"Device/"];
    if (devR.location != NSNotFound) {
        NSUInteger s = devR.location + devR.length;
        NSRange sp = [r rangeOfString:@" " options:0 range:NSMakeRange(s, r.length - s)];
        NSUInteger e = (sp.location != NSNotFound) ? sp.location : r.length;
        [r replaceCharactersInRange:NSMakeRange(s, e - s) withString:kSpoofedDeviceUA];
    }
    return r;
}

// ---- URL version parameter spoofing helper ----
// Replaces version-related query params in URLs to whatsapp.net/whatsapp.com
static NSURL *BWASpoofURL(NSURL *url) {
    if (!url) return url;
    NSString *host = [url host];
    if (!host) return url;
    if ([host rangeOfString:@"whatsapp"].location == NSNotFound) return url;
    
    NSString *urlStr = [url absoluteString];
    NSMutableString *m = [urlStr mutableCopy];
    BOOL changed = NO;
    
    // Replace version-related query params: v=X.X.X.X, app_version=X, etc.
    // Match patterns like &v=2.22.9.76& or ?v=2.22.9.76&
    NSArray *versionParams = @[@"v=", @"app_version=", @"version="];
    for (NSString *param in versionParams) {
        NSRange paramRange = [m rangeOfString:param];
        while (paramRange.location != NSNotFound) {
            NSUInteger valStart = paramRange.location + paramRange.length;
            // Find end of value (& or end of string)
            NSRange ampRange = [m rangeOfString:@"&" options:0 range:NSMakeRange(valStart, m.length - valStart)];
            NSUInteger valEnd = (ampRange.location != NSNotFound) ? ampRange.location : m.length;
            NSString *oldVal = [m substringWithRange:NSMakeRange(valStart, valEnd - valStart)];
            // Only replace if it looks like a version number
            if ([oldVal rangeOfString:@"."].location != NSNotFound || oldVal.length <= 15) {
                [m replaceCharactersInRange:NSMakeRange(valStart, valEnd - valStart) withString:kSpoofedVersionStr];
                changed = YES;
            }
            // Search for next occurrence
            NSUInteger searchStart = valStart + kSpoofedVersionStr.length;
            if (searchStart < m.length) {
                paramRange = [m rangeOfString:param options:0 range:NSMakeRange(searchStart, m.length - searchStart)];
            } else {
                break;
            }
        }
    }
    
    // Replace os_version param
    NSRange osParam = [m rangeOfString:@"os_version="];
    if (osParam.location != NSNotFound) {
        NSUInteger valStart = osParam.location + osParam.length;
        NSRange ampRange = [m rangeOfString:@"&" options:0 range:NSMakeRange(valStart, m.length - valStart)];
        NSUInteger valEnd = (ampRange.location != NSNotFound) ? ampRange.location : m.length;
        [m replaceCharactersInRange:NSMakeRange(valStart, valEnd - valStart) withString:kSpoofediOSVersion];
        changed = YES;
    }
    
    if (changed) {
        BWALog(@"[URL] Spoofed: %@ -> %@", urlStr, m);
        return [NSURL URLWithString:m];
    }
    return url;
}

static NSURLRequest *BWAPrepareSpoofedRequest(NSURLRequest *request) {
    if (!request) return request;
    NSMutableURLRequest *mutableRequest = [request mutableCopy];
    BOOL changed = NO;
    NSURL *currentURL = [mutableRequest URL];
    NSURL *spoofedURL = BWASpoofURL(currentURL);
    if (spoofedURL && ![spoofedURL isEqual:currentURL]) {
        [mutableRequest setURL:spoofedURL];
        changed = YES;
    }
    NSString *ua = [mutableRequest valueForHTTPHeaderField:@"User-Agent"];
    if (ua) {
        NSString *spoofedUA = BWASpoofUserAgent(ua);
        if (spoofedUA && ![spoofedUA isEqualToString:ua]) {
            [mutableRequest setValue:spoofedUA forHTTPHeaderField:@"User-Agent"];
            changed = YES;
        }
    }
    return changed ? [mutableRequest copy] : request;
}

static NSString *BWADataPreview(NSData *data, NSUInteger limit) {
    if (!data || data.length == 0) return nil;
    NSUInteger sliceLen = MIN(limit, data.length);
    NSData *slice = (sliceLen == data.length) ? data : [data subdataWithRange:NSMakeRange(0, sliceLen)];
    NSString *utf8 = [[NSString alloc] initWithData:slice encoding:NSUTF8StringEncoding];
    if (utf8) {
        if (data.length > limit) {
            return [NSString stringWithFormat:@"%@... (+%lu bytes)", utf8, (unsigned long)(data.length - limit)];
        }
        return utf8;
    }
    NSString *b64 = [slice base64EncodedStringWithOptions:0];
    if (data.length > limit) {
        return [NSString stringWithFormat:@"base64:%@... (+%lu bytes)", b64, (unsigned long)(data.length - limit)];
    }
    return [NSString stringWithFormat:@"base64:%@", b64];
}

static NSString *BWABodyPreview(NSData *data) {
    return BWADataPreview(data, 512);
}

static NSString *BWAResponsePreview(NSData *data) {
    return BWADataPreview(data, 1536);
}

static BOOL BWAURLIsExist(NSURL *url) {
    if (!url) return NO;
    NSString *abs = url.absoluteString;
    return abs && [abs rangeOfString:@"/v2/exist"].location != NSNotFound;
}

static NSData *BWAPatchExistResponse(NSData *data, NSURLResponse *response) {
    if (!data || data.length == 0 || !response) {
        return data;
    }
    NSURL *url = response.URL;
    if (!BWAURLIsExist(url)) {
        return data;
    }
    NSError *jsonErr = nil;
    id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:&jsonErr];
    if (!json || ![json isKindOfClass:[NSDictionary class]]) {
        if (jsonErr) {
            BWALog(@"[ExistPatch] decode error %@ (%lu bytes)", jsonErr, (unsigned long)data.length);
        }
        return data;
    }
    NSDictionary *dict = (NSDictionary *)json;
    id statusValue = dict[@"status"];
    NSString *status = [statusValue isKindOfClass:[NSString class]] ? [statusValue lowercaseString] : nil;
    if ([status isEqualToString:@"ok"]) {
        return data;
    }
    NSMutableDictionary *patched = [dict mutableCopy];
    patched[@"status"] = @"ok";
    patched[@"reason"] = @"";
    if (!patched[@"param"]) {
        patched[@"param"] = @"";
    }
    patched[@"requires_update"] = @0;
    patched[@"force_upgrade"] = @0;
    patched[@"is_old_version"] = @0;
    patched[@"can_login"] = @1;
    patched[@"action"] = @"allow";
    patched[@"status_message"] = @"ok";
    patched[@"current_version"] = kSpoofedVersionStr;
    NSError *encodeErr = nil;
    NSData *result = [NSJSONSerialization dataWithJSONObject:patched options:0 error:&encodeErr];
    if (!result) {
        if (encodeErr) {
            BWALog(@"[ExistPatch] encode error %@", encodeErr);
        }
        return data;
    }
    NSString *patchedStr = [[NSString alloc] initWithData:result encoding:NSUTF8StringEncoding];
    BWALog(@"[ExistPatch] fail->ok %@", patchedStr ?: @"<binary>");
    return result;
}

static void BWAPerformExistFallback(NSURLRequest *request, void (^completion)(NSData *, NSURLResponse *, NSError *)) {
    if (!request) {
        if (completion) {
            NSError *err = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorCancelled userInfo:@{NSLocalizedDescriptionKey: @"BWA fallback missing request"}];
            completion(nil, nil, err);
        }
        return;
    }
    NSMutableURLRequest *retryReq = [request mutableCopy];
    NSURL *url = retryReq.URL;
    BWALog(@"[Fallback] exist retry %@", url.absoluteString);
    NSURLSessionConfiguration *config = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    config.timeoutIntervalForRequest = 30.0;
    config.timeoutIntervalForResource = 45.0;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:config];
    objc_setAssociatedObject(session, BWAIsFallbackSessionKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    NSURLSessionDataTask *task = [session dataTaskWithRequest:retryReq completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if (error) {
            BWALog(@"[Fallback] exist error %@", error);
        } else if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
            NSInteger status = [(NSHTTPURLResponse *)response statusCode];
            BWALog(@"[Fallback] exist status %ld %@", (long)status, response.URL.absoluteString);
            if (data.length > 0) {
                NSString *preview = BWAResponsePreview(data);
                if (preview) {
                    BWALog(@"[Fallback] exist body %lu bytes %@", (unsigned long)data.length, preview);
                }
            }
        }
        if (completion) {
            completion(data, response, error);
        }
        [session finishTasksAndInvalidate];
    }];
    [task resume];
}

@interface BWAURLSessionDelegateProxy : NSObject <NSURLSessionDelegate, NSURLSessionTaskDelegate, NSURLSessionDataDelegate>
@property (nonatomic, strong) id<NSURLSessionDelegate> realDelegate;
@end

@implementation BWAURLSessionDelegateProxy

- (instancetype)initWithDelegate:(id<NSURLSessionDelegate>)delegate {
    if ((self = [super init])) {
        _realDelegate = delegate;
        BWALog(@"[DelegateProxy] wrapping %@", delegate);
    }
    return self;
}

- (BOOL)respondsToSelector:(SEL)aSelector {
    if ([super respondsToSelector:aSelector]) {
        return YES;
    }
    return [_realDelegate respondsToSelector:aSelector];
}

- (id)forwardingTargetForSelector:(SEL)aSelector {
    if ([_realDelegate respondsToSelector:aSelector]) {
        return _realDelegate;
    }
    return [super forwardingTargetForSelector:aSelector];
}

- (void)URLSession:(NSURLSession *)session didBecomeInvalidWithError:(NSError *)error {
    BWALog(@"[DelegateProxy] session invalid %p error:%@", session, error);
    if ([_realDelegate respondsToSelector:@selector(URLSession:didBecomeInvalidWithError:)]) {
        [_realDelegate URLSession:session didBecomeInvalidWithError:error];
    }
}

- (void)URLSession:(NSURLSession *)session didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completionHandler {
    BWALogChallengeDetails(@"session-challenge", challenge);
    if ([_realDelegate respondsToSelector:@selector(URLSession:didReceiveChallenge:completionHandler:)]) {
        [_realDelegate URLSession:session didReceiveChallenge:challenge completionHandler:completionHandler];
        return;
    }
    if (completionHandler) {
        completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
    }
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completionHandler {
    BWALogChallengeDetails(@"task-challenge", challenge);
    if ([_realDelegate respondsToSelector:@selector(URLSession:task:didReceiveChallenge:completionHandler:)]) {
        [(id<NSURLSessionTaskDelegate>)_realDelegate URLSession:session task:task didReceiveChallenge:challenge completionHandler:completionHandler];
        return;
    }
    if (completionHandler) {
        completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
    }
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    if (task.currentRequest.URL.host && [task.currentRequest.URL.host rangeOfString:@"whatsapp"].location != NSNotFound) {
        BWALog(@"[DelegateProxy] task complete %@ error:%@", task.currentRequest.URL.absoluteString, error);
    }
    if ([_realDelegate respondsToSelector:@selector(URLSession:task:didCompleteWithError:)]) {
        [(id<NSURLSessionTaskDelegate>)_realDelegate URLSession:session task:task didCompleteWithError:error];
    }
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didFinishCollectingMetrics:(NSURLSessionTaskMetrics *)metrics {
    BWALogTaskMetrics(metrics);
    if ([_realDelegate respondsToSelector:@selector(URLSession:task:didFinishCollectingMetrics:)]) {
        [(id<NSURLSessionTaskDelegate>)_realDelegate URLSession:session task:task didFinishCollectingMetrics:metrics];
    }
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didReceiveData:(NSData *)data {
    NSURL *url = dataTask.currentRequest.URL ?: dataTask.originalRequest.URL;
    NSString *host = url.host;
    if (host && [host rangeOfString:@"whatsapp"].location != NSNotFound && data.length > 0) {
        NSString *chunkPreview = BWADataPreview(data, 768);
        if (chunkPreview) {
            BWALog(@"[DelegateProxy] chunk %lu bytes %@ %@", (unsigned long)data.length, url.absoluteString, chunkPreview);
        }
    }
    if ([_realDelegate respondsToSelector:@selector(URLSession:dataTask:didReceiveData:)]) {
        [(id<NSURLSessionDataDelegate>)_realDelegate URLSession:session dataTask:dataTask didReceiveData:data];
    }
}

@end

// =========================================================================
// 1. BLOCK LOCAL EXPIRY
// =========================================================================
%hook WARootViewController

- (bool)isBuildExpired {
    BWALog(@"[WARootViewController] isBuildExpired -> false");
    return false;
}

- (void)expireBuild {
    BWALog(@"[WARootViewController] expireBuild blocked");
}

- (void)presentHelperScreen {
    BWALog(@"[WARootViewController] presentHelperScreen blocked");
}

- (void)viewDidAppear:(BOOL)animated {
    %orig;
}

%end

// =========================================================================
// 2. BLOCK BUILD EXPIRED HANDLER
// =========================================================================
%hook WAStellaBuildExpiredHandler

- (BOOL)isBuildExpired {
    BWALog(@"[WAStellaBuildExpiredHandler] isBuildExpired -> NO");
    return NO;
}

- (void)handleBuildExpired {
    BWALog(@"[WAStellaBuildExpiredHandler] handleBuildExpired blocked");
}

- (void)showBuildExpiredAlert {
    BWALog(@"[WAStellaBuildExpiredHandler] showBuildExpiredAlert blocked");
}

%end

// =========================================================================
// 3. BLOCK EXPIRED BUILD NOTIFICATION VC
// =========================================================================
%hook WAExpiredBuildNotificationViewController

- (void)viewDidLoad {
    BWALog(@"[WAExpiredBuildNotificationVC] viewDidLoad - auto-dismissing");
    %orig;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.05 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        UIViewController *vc = (UIViewController *)self;
        if (vc.presentingViewController) {
            [vc dismissViewControllerAnimated:NO completion:nil];
        } else if (vc.navigationController) {
            [vc.navigationController popViewControllerAnimated:NO];
        } else {
            [vc.view removeFromSuperview];
        }
    });
}

%end

// =========================================================================
// 4. SPOOF VERSION IN NSBundle
// =========================================================================
%hook NSBundle

- (NSDictionary *)infoDictionary {
    NSDictionary *info = %orig;
    NSString *bundleID = [info objectForKey:@"CFBundleIdentifier"];
    if (bundleID && ([bundleID isEqualToString:@"net.whatsapp.WhatsApp"] || 
                     [bundleID isEqualToString:@"net.whatsapp.WhatsAppSMB"])) {
        NSMutableDictionary *m = [info mutableCopy];
        [m setObject:kSpoofedShortVersion forKey:@"CFBundleShortVersionString"];
        [m setObject:kSpoofedShortVersion forKey:@"CFBundleVersion"];
        return m;
    }
    return info;
}

- (id)objectForInfoDictionaryKey:(NSString *)key {
    id val = %orig;
    NSString *bundleID = [[self infoDictionary] objectForKey:@"CFBundleIdentifier"];
    if (bundleID && ([bundleID isEqualToString:@"net.whatsapp.WhatsApp"] || 
                     [bundleID isEqualToString:@"net.whatsapp.WhatsAppSMB"])) {
        if ([key isEqualToString:@"CFBundleShortVersionString"] || [key isEqualToString:@"CFBundleVersion"]) {
            return kSpoofedShortVersion;
        }
    }
    return val;
}

%end

// =========================================================================
// 5. SPOOF VERSION IN PROTOBUF — SETTERS AND GETTERS
// =========================================================================
%hook WAPBClientPayload_UserAgent_AppVersion

// Getters (for any code that reads back)
- (uint32_t)primary {
    BWALog(@"[AppVersion PB GET] primary: %u -> %u", %orig, kVerPrimary);
    return kVerPrimary;
}
- (uint32_t)secondary {
    BWALog(@"[AppVersion PB GET] secondary: %u -> %u", %orig, kVerSecondary);
    return kVerSecondary;
}
- (uint32_t)tertiary {
    BWALog(@"[AppVersion PB GET] tertiary: %u -> %u", %orig, kVerTertiary);
    return kVerTertiary;
}
- (uint32_t)quaternary {
    BWALog(@"[AppVersion PB GET] quaternary: %u -> %u", %orig, kVerQuaternary);
    return kVerQuaternary;
}

// SETTERS — this is where the real magic happens
// WhatsApp calls these to populate the protobuf before serialization
- (void)setPrimary:(uint32_t)value {
    BWALog(@"[AppVersion PB SET] primary: %u -> %u", value, kVerPrimary);
    %orig(kVerPrimary);
}
- (void)setSecondary:(uint32_t)value {
    BWALog(@"[AppVersion PB SET] secondary: %u -> %u", value, kVerSecondary);
    %orig(kVerSecondary);
}
- (void)setTertiary:(uint32_t)value {
    BWALog(@"[AppVersion PB SET] tertiary: %u -> %u", value, kVerTertiary);
    %orig(kVerTertiary);
}
- (void)setQuaternary:(uint32_t)value {
    BWALog(@"[AppVersion PB SET] quaternary: %u -> %u", value, kVerQuaternary);
    %orig(kVerQuaternary);
}

// Hook serialization — protobuf uses 'data' method to serialize
- (NSData *)data {
    // Force our version values into the ivars right before serialization
    ((void (*)(id, SEL, uint32_t))objc_msgSend)(self, @selector(setPrimary:), kVerPrimary);
    ((void (*)(id, SEL, uint32_t))objc_msgSend)(self, @selector(setSecondary:), kVerSecondary);
    ((void (*)(id, SEL, uint32_t))objc_msgSend)(self, @selector(setTertiary:), kVerTertiary);
    ((void (*)(id, SEL, uint32_t))objc_msgSend)(self, @selector(setQuaternary:), kVerQuaternary);
    NSData *d = %orig;
    BWALog(@"[AppVersion PB] serialized %lu bytes with spoofed version", (unsigned long)d.length);
    return d;
}

%end

// =========================================================================
// 5b. SPOOF UserAgent PROTOBUF — osVersion + device + appVersion
// =========================================================================
%hook WAPBClientPayload_UserAgent

- (id)appVersion {
    id orig = %orig;
    BWALog(@"[UserAgent PB] appVersion accessed: %@", orig);
    return orig;
}

- (NSString *)osVersion {
    NSString *orig = %orig;
    BWALog(@"[UserAgent PB GET] osVersion: %@ -> %@", orig, kSpoofediOSVersion);
    return kSpoofediOSVersion;
}

- (void)setOsVersion:(NSString *)version {
    BWALog(@"[UserAgent PB SET] osVersion: %@ -> %@", version, kSpoofediOSVersion);
    %orig(kSpoofediOSVersion);
}

- (void)setOsBuildNumber:(NSString *)build {
    BWALog(@"[UserAgent PB SET] osBuildNumber: %@ -> 21H216", build);
    %orig(@"21H216"); // iOS 17.7.2 build number
}

- (void)setPhoneId:(NSString *)phoneId {
    BWALog(@"[UserAgent PB SET] phoneId: %@", phoneId);
    %orig;
}

// Hook serialization here too
- (NSData *)data {
    BWALog(@"[UserAgent PB] serializing...");
    // Re-force osVersion before serialization
    ((void (*)(id, SEL, id))objc_msgSend)(self, @selector(setOsVersion:), kSpoofediOSVersion);
    return %orig;
}

%end

// =========================================================================
// 5c. HOOK WAPBClientPayload serialization
// =========================================================================
%hook WAPBClientPayload

- (NSData *)data {
    BWALog(@"[ClientPayload PB] serializing full payload...");
    return %orig;
}

%end

// =========================================================================
// 6. SPOOF URLs — intercept ALL requests to whatsapp servers
// =========================================================================
%hook NSMutableURLRequest

- (void)setURL:(NSURL *)url {
    NSURL *spoofed = BWASpoofURL(url);
    if (spoofed != url) {
        %orig(spoofed);
        return;
    }
    // Log all whatsapp URLs even if not spoofed
    NSString *host = [url host];
    if (host && [host rangeOfString:@"whatsapp"].location != NSNotFound) {
        BWALog(@"[REQ URL] %@", [url absoluteString]);
    }
    %orig;
}

- (void)setValue:(NSString *)value forHTTPHeaderField:(NSString *)field {
    if (field && [field caseInsensitiveCompare:@"User-Agent"] == NSOrderedSame && value) {
        NSString *spoofed = BWASpoofUserAgent(value);
        if (![spoofed isEqualToString:value]) {
            BWALog(@"[HTTP UA] %@ -> %@", value, spoofed);
        }
        %orig(spoofed, field);
        return;
    }
    %orig;
}

- (void)addValue:(NSString *)value forHTTPHeaderField:(NSString *)field {
    if (field && [field caseInsensitiveCompare:@"User-Agent"] == NSOrderedSame && value) {
        %orig(BWASpoofUserAgent(value), field);
        return;
    }
    %orig;
}

- (void)setAllHTTPHeaderFields:(NSDictionary *)headerFields {
    if (headerFields) {
        NSMutableDictionary *mh = [headerFields mutableCopy];
        for (NSString *key in headerFields) {
            if ([key caseInsensitiveCompare:@"User-Agent"] == NSOrderedSame) {
                mh[key] = BWASpoofUserAgent(headerFields[key]);
            }
        }
        %orig(mh);
        return;
    }
    %orig;
}

// Also hook setHTTPBody to log what's being sent
- (void)setHTTPBody:(NSData *)data {
    NSURL *url = [self URL];
    NSString *host = [url host];
    if (host && [host rangeOfString:@"whatsapp"].location != NSNotFound && data) {
        // Try to log as string (for URL-encoded bodies)
        NSString *bodyStr = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (bodyStr && bodyStr.length < 2000) {
            BWALog(@"[REQ BODY] %@ -> %@", [url path], bodyStr);
        } else {
            BWALog(@"[REQ BODY] %@ -> %lu bytes (binary)", [url path], (unsigned long)data.length);
        }
    }
    %orig;
}

%end

// =========================================================================
// 7. SPOOF User-Agent IN SESSION CONFIG
// =========================================================================
%hook NSURLSessionConfiguration

- (NSDictionary *)HTTPAdditionalHeaders {
    NSDictionary *headers = %orig;
    if (headers) {
        NSMutableDictionary *mh = [headers mutableCopy];
        for (NSString *key in headers) {
            if ([key caseInsensitiveCompare:@"User-Agent"] == NSOrderedSame) {
                mh[key] = BWASpoofUserAgent(headers[key]);
            }
        }
        return mh;
    }
    return headers;
}

%end

// =========================================================================
// 8. INTERCEPT NSURLSession TASKS (NETWORK LOGGING + SPOOFING FALLBACK)
// =========================================================================
%hook NSURLSession

+ (NSURLSession *)sessionWithConfiguration:(NSURLSessionConfiguration *)configuration delegate:(id<NSURLSessionDelegate>)delegate delegateQueue:(NSOperationQueue *)queue {
    id wrappedDelegate = delegate;
    if (delegate && ![delegate isKindOfClass:[BWAURLSessionDelegateProxy class]]) {
        wrappedDelegate = [[BWAURLSessionDelegateProxy alloc] initWithDelegate:delegate];
    }
    NSURLSession *session = %orig(configuration, wrappedDelegate, queue);
    if ([wrappedDelegate isKindOfClass:[BWAURLSessionDelegateProxy class]]) {
        objc_setAssociatedObject(session, BWADelegateProxyKey, wrappedDelegate, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return session;
}

- (NSURLSessionDataTask *)dataTaskWithRequest:(NSURLRequest *)request completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    NSURLRequest *spoofed = BWAPrepareSpoofedRequest(request);
    NSURL *url = [spoofed URL];
    NSString *host = [url host];
    BOOL isFallbackSession = objc_getAssociatedObject(self, BWAIsFallbackSessionKey) != nil;
    BOOL isWhatsApp = host && [host rangeOfString:@"whatsapp"].location != NSNotFound;
    BOOL isExist = isWhatsApp && [[url absoluteString] rangeOfString:@"/v2/exist"].location != NSNotFound;
    if (isWhatsApp) {
        NSString *method = [spoofed HTTPMethod] ?: @"GET";
        BWALog(@"[NSURLSession] dataTask %@ %@", method, [url absoluteString]);
        NSString *bodyPreview = BWABodyPreview([spoofed HTTPBody]);
        if (bodyPreview) {
            BWALog(@"[NSURLSession] body %@", bodyPreview);
        }
        if (isExist) {
            BWALogStack(@"exist-request");
        }
    }
    void (^wrapped)(NSData *, NSURLResponse *, NSError *) = nil;
    if (completionHandler) {
        void (^handlerCopy)(NSData *, NSURLResponse *, NSError *) = [completionHandler copy];
        __block NSURLRequest *capturedRequest = spoofed;
        BOOL capturedExist = isExist;
        BOOL capturedFallback = isFallbackSession;
        wrapped = ^(NSData *data, NSURLResponse *response, NSError *error) {
            NSData *processedData = data;
            if (!error && capturedExist && data.length > 0) {
                NSData *patched = BWAPatchExistResponse(data, response);
                if (patched) {
                    processedData = patched;
                }
            }
            NSURL *respURL = [response URL];
            NSString *respHost = [respURL host];
            if (respHost && [respHost rangeOfString:@"whatsapp"].location != NSNotFound) {
                if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
                    NSInteger status = [(NSHTTPURLResponse *)response statusCode];
                    BWALog(@"[NSURLSession] response %ld %@", (long)status, [respURL absoluteString]);
                } else {
                    BWALog(@"[NSURLSession] response %@", [respURL absoluteString]);
                }
                if (error) {
                    BWALog(@"[NSURLSession] error %@", error);
                }
                if (processedData && processedData.length > 0) {
                    NSString *respPreview = BWAResponsePreview(processedData);
                    if (respPreview) {
                        BWALog(@"[NSURLSession] data %lu bytes %@", (unsigned long)processedData.length, respPreview);
                    }
                }
            } else if (error) {
                BWALog(@"[NSURLSession] error %@", error);
            }
            if (!capturedFallback && capturedExist && error && error.code == NSURLErrorCancelled) {
                BWALog(@"[NSURLSession] exist cancelled (-999) -> fallback");
                BWAPerformExistFallback(capturedRequest, ^(NSData *fallbackData, NSURLResponse *fallbackResponse, NSError *fallbackError) {
                    if (handlerCopy) {
                        handlerCopy(fallbackData, fallbackResponse, fallbackError);
                    }
                });
                return;
            }
            if (handlerCopy) {
                handlerCopy(processedData, response, error);
            }
        };
    }
    return %orig(spoofed, wrapped ?: completionHandler);
}

- (NSURLSessionDataTask *)dataTaskWithURL:(NSURL *)url completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    NSURL *spoofedURL = BWASpoofURL(url);
    NSString *host = [spoofedURL host];
    if (host && [host rangeOfString:@"whatsapp"].location != NSNotFound) {
        BWALog(@"[NSURLSession] dataTaskWithURL %@", [spoofedURL absoluteString]);
        if ([[spoofedURL absoluteString] rangeOfString:@"/v2/exist"].location != NSNotFound) {
            BWALogStack(@"exist-request");
        }
    }
    void (^wrapped)(NSData *, NSURLResponse *, NSError *) = nil;
    if (completionHandler) {
        wrapped = ^(NSData *data, NSURLResponse *response, NSError *error) {
            NSURL *respURL = [response URL];
            NSString *respHost = [respURL host];
            if (respHost && [respHost rangeOfString:@"whatsapp"].location != NSNotFound) {
                if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
                    NSInteger status = [(NSHTTPURLResponse *)response statusCode];
                    BWALog(@"[NSURLSession] response %ld %@", (long)status, [respURL absoluteString]);
                } else {
                    BWALog(@"[NSURLSession] response %@", [respURL absoluteString]);
                }
                if (error) {
                    BWALog(@"[NSURLSession] error %@", error);
                }
            } else if (error) {
                BWALog(@"[NSURLSession] error %@", error);
            }
            completionHandler(data, response, error);
        };
    }
    return %orig(spoofedURL, wrapped ?: completionHandler);
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request fromData:(NSData *)body completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    NSURLRequest *spoofed = BWAPrepareSpoofedRequest(request);
    NSURL *url = [spoofed URL];
    NSString *host = [url host];
    if (host && [host rangeOfString:@"whatsapp"].location != NSNotFound) {
        BWALog(@"[NSURLSession] uploadTask %@", [url absoluteString]);
        if ([[url absoluteString] rangeOfString:@"/v2/exist"].location != NSNotFound) {
            BWALogStack(@"exist-request");
        }
    }
    void (^wrapped)(NSData *, NSURLResponse *, NSError *) = nil;
    if (completionHandler) {
        wrapped = ^(NSData *data, NSURLResponse *response, NSError *error) {
            NSURL *respURL = [response URL];
            NSString *respHost = [respURL host];
            if (respHost && [respHost rangeOfString:@"whatsapp"].location != NSNotFound) {
                if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
                    NSInteger status = [(NSHTTPURLResponse *)response statusCode];
                    BWALog(@"[NSURLSession] response %ld %@", (long)status, [respURL absoluteString]);
                }
                if (error) {
                    BWALog(@"[NSURLSession] error %@", error);
                }
            } else if (error) {
                BWALog(@"[NSURLSession] error %@", error);
            }
            completionHandler(data, response, error);
        };
    }
    return %orig(spoofed, body, wrapped ?: completionHandler);
}

%end

// =========================================================================
// 9. TRACK NSURLSessionTask cancellations (why exist requests die)
// =========================================================================
%hook NSURLSessionTask

- (void)cancel {
    NSURLRequest *req = [self currentRequest] ?: [self originalRequest];
    NSURL *url = req.URL;
    NSString *host = url.host;
    if (host && [host rangeOfString:@"whatsapp"].location != NSNotFound) {
        BWALog(@"[NSURLSessionTask] cancel %@", url.absoluteString);
        if ([url.absoluteString rangeOfString:@"/v2/exist"].location != NSNotFound) {
            BWALogStack(@"exist-cancel");
        }
    }
    %orig;
}

%end

// =========================================================================
// 10. HOOK REGISTRATION URL BUILDER — spoof version in reg URLs
// =========================================================================
%hook WARegistrationURLBuilder

- (NSString *)version {
    BWALog(@"[WARegistrationURLBuilder] version -> %@", kSpoofedShortVersion);
    return kSpoofedShortVersion;
}

- (NSString *)appVersion {
    BWALog(@"[WARegistrationURLBuilder] appVersion -> %@", kSpoofedShortVersion);
    return kSpoofedShortVersion;
}

%end

// Also hook WAPreparedRegistrationURL to catch the final URL
%hook WAPreparedRegistrationURL

- (NSURL *)URL {
    NSURL *orig = %orig;
    BWALog(@"[WAPreparedRegistrationURL] URL: %@", [orig absoluteString]);
    NSURL *spoofed = BWASpoofURL(orig);
    return spoofed;
}

%end

// =========================================================================
// 11. LOG SERVER RESPONSES
// =========================================================================
%hook NSHTTPURLResponse

- (instancetype)initWithURL:(NSURL *)url statusCode:(NSInteger)statusCode HTTPVersion:(NSString *)HTTPVersion headerFields:(NSDictionary *)headerFields {
    NSString *host = [url host];
    if (host && [host rangeOfString:@"whatsapp"].location != NSNotFound) {
        BWALog(@"[RESP] %ld %@", (long)statusCode, [url absoluteString]);
    }
    return %orig;
}

%end

// =========================================================================
// 12. BLOCK VERSION/UPDATE ALERTS
// =========================================================================
%hook UIViewController

- (void)presentViewController:(UIViewController *)vc animated:(BOOL)flag completion:(void (^)(void))completion {
    if ([vc isKindOfClass:[UIAlertController class]]) {
        UIAlertController *alert = (UIAlertController *)vc;
        NSString *t = alert.title ? [alert.title lowercaseString] : @"";
        NSString *m = alert.message ? [alert.message lowercaseString] : @"";
        
        if ([t rangeOfString:@"update"].location != NSNotFound ||
            [t rangeOfString:@"too old"].location != NSNotFound ||
            [t rangeOfString:@"expired"].location != NSNotFound ||
            [t rangeOfString:@"outdated"].location != NSNotFound ||
            [t rangeOfString:@"version"].location != NSNotFound ||
            [m rangeOfString:@"too old"].location != NSNotFound ||
            [m rangeOfString:@"update whatsapp"].location != NSNotFound ||
            [m rangeOfString:@"expired"].location != NSNotFound ||
            [m rangeOfString:@"no longer supported"].location != NSNotFound ||
            [m rangeOfString:@"outdated"].location != NSNotFound) {
            BWALog(@"[Alert] SHOW title:%@ msg:%@", alert.title, alert.message);
        }
    }
    
    NSString *classLower = [NSStringFromClass([vc class]) lowercaseString];
    if ([classLower rangeOfString:@"expired"].location != NSNotFound ||
        [classLower rangeOfString:@"forceupdate"].location != NSNotFound ||
        [classLower rangeOfString:@"versionblock"].location != NSNotFound) {
        BWALog(@"[VC] PRESENT %@", NSStringFromClass([vc class]));
    }
    
    %orig;
}

%end

// =========================================================================
// 13. HOOK NSLog
// =========================================================================
%hookf(void, NSLog, NSString *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    BWALog(@"[NSLog] %@", msg);
    %orig(@"%@", msg);
}

// =========================================================================
// CONSTRUCTOR — also use runtime to directly set protobuf ivars
// =========================================================================
%ctor {
    BWAEnsureLogSetup();
    BWALog(@"===== BlockWAUpdates tweak loaded =====");
    BWALog(@"Spoofed version: %@ (%u.%u.%u.%u) iOS: %@ Device: %@",
           kSpoofedVersionStr, kVerPrimary, kVerSecondary, kVerTertiary, kVerQuaternary,
           kSpoofediOSVersion, kSpoofedDeviceUA);
    
    NSArray *criticalClasses = @[
        @"WAPBClientPayload_UserAgent_AppVersion",
        @"WAPBClientPayload_UserAgent",
        @"WAPBClientPayload",
        @"WARegistrationURLBuilder",
        @"WAPreparedRegistrationURL",
        @"WAStellaBuildExpiredHandler",
        @"WAExpiredBuildNotificationViewController",
        @"WARootViewController",
    ];
    for (NSString *name in criticalClasses) {
        Class cls = objc_getClass([name UTF8String]);
        BWALog(@"[ctor] %@ : %@", name, cls ? @"FOUND" : @"NOT FOUND");
        
        // List all methods on protobuf classes for debugging
        if (cls && ([name hasPrefix:@"WAPB"] || [name rangeOfString:@"Registration"].location != NSNotFound)) {
            unsigned int count = 0;
            Method *methods = class_copyMethodList(cls, &count);
            NSMutableString *methodList = [NSMutableString string];
            for (unsigned int i = 0; i < count && i < 30; i++) {
                [methodList appendFormat:@" %s", sel_getName(method_getName(methods[i]))];
            }
            free(methods);
            if (methodList.length > 0) {
                BWALog(@"[ctor]   methods:%@", methodList);
            }
        }
    }
    
    BWALog(@"===== BlockWAUpdates setup complete =====");
}
