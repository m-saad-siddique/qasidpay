// QasidSecurity Turbo Native Module (iOS). Conforms to the codegen protocol generated from
// mobile/src/native/NativeQasidSecurity.ts (codegenConfig name "QasidSecuritySpec") and forwards every
// call to the Swift QPSecurityCore. No secret ever crosses into JS: only public keys, signatures,
// attestation blobs and opaque values the JS layer must forward to the server.
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <React/RCTBridgeModule.h>
#import <QasidSecuritySpec/QasidSecuritySpec.h>
#import "QasidPay-Swift.h"

@interface QasidSecurity : NSObject <NativeQasidSecuritySpec>
@end

static void QPSettle(id result, NSError *error, RCTPromiseResolveBlock resolve, RCTPromiseRejectBlock reject)
{
  if (error != nil) {
    NSString *code = error.userInfo[@"code"] ?: @"native_error";
    reject(code, error.localizedDescription ?: code, error);
  } else {
    resolve(result == nil || result == (id)[NSNull null] ? nil : result);
  }
}

@implementation QasidSecurity

RCT_EXPORT_MODULE(QasidSecurity)

+ (BOOL)requiresMainQueueSetup
{
  return NO;
}

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:(const facebook::react::ObjCTurboModule::InitParams &)params
{
  return std::make_shared<facebook::react::NativeQasidSecuritySpecJSI>(params);
}

#pragma mark - keys

- (void)getKeyInfo:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared getKeyInfo:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)generateKeys:(NSString *)attestationChallengeB64 resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared generateKeys:attestationChallengeB64 completion:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)deleteKeys:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared deleteKeys:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)signDevice:(NSString *)payload resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared signDevice:payload completion:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)signPresence:(NSString *)payload
               title:(NSString *)title
            subtitle:(NSString *)subtitle
             resolve:(RCTPromiseResolveBlock)resolve
              reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared signPresence:payload title:title subtitle:subtitle completion:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

#pragma mark - secure storage

- (void)secureSet:(NSString *)key
            value:(NSString *)value
      requireAuth:(BOOL)requireAuth
          resolve:(RCTPromiseResolveBlock)resolve
           reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared secureSet:key value:value requireAuth:requireAuth completion:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)secureGet:(NSString *)key
      requireAuth:(BOOL)requireAuth
      promptTitle:(NSString *)promptTitle
          resolve:(RCTPromiseResolveBlock)resolve
           reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared secureGet:key requireAuth:requireAuth prompt:promptTitle completion:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)secureDelete:(NSString *)key resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared secureDelete:key completion:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)secureWipe:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared secureWipe:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

#pragma mark - platform helpers

- (void)randomBytesB64Url:(double)length resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared randomBytesB64Url:(NSInteger)length completion:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)biometricStatus:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared biometricStatus:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)collectSignals:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared collectSignals:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)requestIntegrityToken:(NSString *)requestHashHex
           cloudProjectNumber:(NSString *)cloudProjectNumber
                      resolve:(RCTPromiseResolveBlock)resolve
                       reject:(RCTPromiseRejectBlock)reject
{
  (void)cloudProjectNumber; // Play Integrity only
  [QPSecurityCore.shared requestIntegrityToken:requestHashHex completion:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)setSecureScreen:(BOOL)enabled
{
  [QPSecurityCore.shared setSecureScreen:enabled];
}

- (void)copySensitive:(NSString *)text clearAfterMs:(double)clearAfterMs
{
  [QPSecurityCore.shared copySensitive:text clearAfterMs:clearAfterMs];
}

#pragma mark - camera flows

- (void)scanQr:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared scanQr:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)captureLiveness:(NSArray *)challenges resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  NSMutableArray<NSString *> *list = [NSMutableArray arrayWithCapacity:challenges.count];
  for (id c in challenges) {
    if ([c isKindOfClass:[NSString class]]) {
      [list addObject:c];
    }
  }
  [QPSecurityCore.shared captureLiveness:list completion:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)captureDocument:(NSString *)side resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared captureDocument:side completion:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

#pragma mark - notifications / passkeys

- (void)showLocalNotification:(NSString *)notificationId title:(NSString *)title body:(NSString *)body
{
  [QPSecurityCore.shared showLocalNotification:notificationId title:title body:body];
}

- (void)getPushToken:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared getPushToken:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)passkeyGet:(NSString *)requestJson resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared passkeyGet:requestJson completion:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

- (void)passkeyCreate:(NSString *)requestJson resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [QPSecurityCore.shared passkeyCreate:requestJson completion:^(id r, NSError *e) { QPSettle(r, e, resolve, reject); }];
}

@end
