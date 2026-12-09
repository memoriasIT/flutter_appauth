#import "AppAuthIOSAuthorization.h"

static NSString *const NO_PRESENTING_VIEW_CONTROLLER_MESSAGE =
    @"Unable to find a view controller to present from. This can happen when "
    @"the app is not in the foreground.";

@implementation AppAuthIOSAuthorization

- (nullable id<OIDExternalUserAgentSession>)
    performAuthorization:(OIDServiceConfiguration *)serviceConfiguration
                clientId:(NSString *)clientId
            clientSecret:(NSString *)clientSecret
                  scopes:(NSArray *)scopes
             redirectUrl:(NSString *)redirectUrl
    additionalParameters:(NSDictionary *)additionalParameters
       externalUserAgent:(NSNumber *)externalUserAgent
                  result:(FlutterResult)result
            exchangeCode:(BOOL)exchangeCode
                   nonce:(NSString *)nonce {
  NSString *codeVerifier = [OIDAuthorizationRequest generateCodeVerifier];
  NSString *codeChallenge =
      [OIDAuthorizationRequest codeChallengeS256ForVerifier:codeVerifier];

  OIDAuthorizationRequest *request = [[OIDAuthorizationRequest alloc]
      initWithConfiguration:serviceConfiguration
                   clientId:clientId
               clientSecret:clientSecret
                      scope:[OIDScopeUtilities scopesWithArray:scopes]
                redirectURL:[NSURL URLWithString:redirectUrl]
               responseType:OIDResponseTypeCode
                      state:[OIDAuthorizationRequest generateState]
                      nonce:nonce != nil
                                ? nonce
                                : [OIDAuthorizationRequest generateState]
               codeVerifier:codeVerifier
              codeChallenge:codeChallenge
        codeChallengeMethod:OIDOAuthorizationRequestCodeChallengeMethodS256
       additionalParameters:additionalParameters];
  UIViewController *rootViewController = [self rootViewController];
  id<OIDExternalUserAgent> agent =
      [self userAgentWithViewController:rootViewController
                      externalUserAgent:externalUserAgent];
  if (!agent) {
    [FlutterAppAuth
        finishWithError:exchangeCode ? AUTHORIZE_AND_EXCHANGE_CODE_ERROR_CODE
                                     : AUTHORIZE_ERROR_CODE
                message:NO_PRESENTING_VIEW_CONTROLLER_MESSAGE
                 result:result
                  error:nil];
    return nil;
  }
  if (exchangeCode) {
    return [OIDAuthState
        authStateByPresentingAuthorizationRequest:request
                                externalUserAgent:agent
                                         callback:^(
                                             OIDAuthState *_Nullable authState,
                                             NSError *_Nullable error) {
                                           if (authState) {
                                             result([FlutterAppAuth
                                                 processResponses:
                                                     authState.lastTokenResponse
                                                     authResponse:
                                                         authState
                                                             .lastAuthorizationResponse]);

                                           } else {
                                             [FlutterAppAuth
                                                 finishWithError:
                                                     AUTHORIZE_AND_EXCHANGE_CODE_ERROR_CODE
                                                         message:
                                                             [FlutterAppAuth
                                                                 formatMessageWithError:
                                                                     AUTHORIZE_ERROR_MESSAGE_FORMAT
                                                                                  error:
                                                                                      error]
                                                          result:result
                                                           error:error];
                                           }
                                         }];
  } else {
    return [OIDAuthorizationService
        presentAuthorizationRequest:request
                  externalUserAgent:agent
                           callback:^(OIDAuthorizationResponse
                                          *_Nullable authorizationResponse,
                                      NSError *_Nullable error) {
                             if (authorizationResponse) {
                               NSMutableDictionary *processedResponse =
                                   [[NSMutableDictionary alloc] init];
                               [processedResponse
                                   setObject:authorizationResponse
                                                 .additionalParameters
                                      forKey:
                                          @"authorizationAdditionalParameters"];
                               [processedResponse
                                   setObject:authorizationResponse
                                                 .authorizationCode
                                      forKey:@"authorizationCode"];
                               [processedResponse
                                   setObject:authorizationResponse.request
                                                 .codeVerifier
                                      forKey:@"codeVerifier"];
                               [processedResponse
                                   setObject:authorizationResponse.request.nonce
                                      forKey:@"nonce"];
                               result(processedResponse);
                             } else {
                               [FlutterAppAuth
                                   finishWithError:AUTHORIZE_ERROR_CODE
                                           message:
                                               [FlutterAppAuth
                                                   formatMessageWithError:
                                                       AUTHORIZE_ERROR_MESSAGE_FORMAT
                                                                    error:error]
                                            result:result
                                             error:error];
                             }
                           }];
  }
}

- (nullable id<OIDExternalUserAgentSession>)
    performEndSessionRequest:(OIDServiceConfiguration *)serviceConfiguration
           requestParameters:(EndSessionRequestParameters *)requestParameters
                      result:(FlutterResult)result {
  NSURL *postLogoutRedirectURL =
      requestParameters.postLogoutRedirectUrl
          ? [NSURL URLWithString:requestParameters.postLogoutRedirectUrl]
          : nil;

  OIDEndSessionRequest *endSessionRequest =
      requestParameters.state
          ? [[OIDEndSessionRequest alloc]
                initWithConfiguration:serviceConfiguration
                          idTokenHint:requestParameters.idTokenHint
                postLogoutRedirectURL:postLogoutRedirectURL
                                state:requestParameters.state
                 additionalParameters:requestParameters.additionalParameters]
          : [[OIDEndSessionRequest alloc]
                initWithConfiguration:serviceConfiguration
                          idTokenHint:requestParameters.idTokenHint
                postLogoutRedirectURL:postLogoutRedirectURL
                 additionalParameters:requestParameters.additionalParameters];

  UIViewController *rootViewController = [self rootViewController];
  id<OIDExternalUserAgent> externalUserAgent =
      [self userAgentWithViewController:rootViewController
                      externalUserAgent:requestParameters.externalUserAgent];
  if (!externalUserAgent) {
    [FlutterAppAuth finishWithError:END_SESSION_ERROR_CODE
                            message:NO_PRESENTING_VIEW_CONTROLLER_MESSAGE
                             result:result
                              error:nil];
    return nil;
  }

  return [OIDAuthorizationService
      presentEndSessionRequest:endSessionRequest
             externalUserAgent:externalUserAgent
                      callback:^(
                          OIDEndSessionResponse *_Nullable endSessionResponse,
                          NSError *_Nullable error) {
                        if (!endSessionResponse) {
                          NSString *message = [NSString
                              stringWithFormat:END_SESSION_ERROR_MESSAGE_FORMAT,
                                               [error localizedDescription]];
                          [FlutterAppAuth finishWithError:END_SESSION_ERROR_CODE
                                                  message:message
                                                   result:result
                                                    error:error];
                          return;
                        }
                        NSMutableDictionary *processedResponse =
                            [[NSMutableDictionary alloc] init];
                        [processedResponse setObject:endSessionResponse.state
                                              forKey:@"state"];
                        result(processedResponse);
                      }];
}

// Returns nil when the user agent needs a view controller to present from but
// none was found, instead of letting AppAuth assert on a nil view controller.
- (nullable id<OIDExternalUserAgent>)
    userAgentWithViewController:(UIViewController *)rootViewController
              externalUserAgent:(NSNumber *)externalUserAgent {
  NSInteger agent = [externalUserAgent integerValue];
  BOOL usesCustomBrowser =
      agent == CustomBrowserSafari || agent == CustomBrowserChrome ||
      agent == CustomBrowserFirefox || agent == CustomBrowserOpera;
  if (!rootViewController && !usesCustomBrowser) {
    return nil;
  }
  if ([externalUserAgent integerValue] == EphemeralASWebAuthenticationSession) {
    return [[OIDExternalUserAgentIOS alloc]
        initWithPresentingViewController:rootViewController
                 prefersEphemeralSession:YES];
  }
  if ([externalUserAgent integerValue] == SafariViewController) {
    return [[OIDExternalUserAgentIOSSafariViewController alloc]
        initWithPresentingViewController:rootViewController];
  }
  if ([externalUserAgent integerValue] == CustomBrowserSafari) {
    return [OIDExternalUserAgentIOSCustomBrowser CustomBrowserSafari];
  }
  if ([externalUserAgent integerValue] == CustomBrowserChrome) {
    return [OIDExternalUserAgentIOSCustomBrowser CustomBrowserChrome];
  }
  if ([externalUserAgent integerValue] == CustomBrowserFirefox) {
    return [OIDExternalUserAgentIOSCustomBrowser CustomBrowserFirefox];
  }
  if ([externalUserAgent integerValue] == CustomBrowserOpera) {
    return [OIDExternalUserAgentIOSCustomBrowser CustomBrowserOpera];
  }
  return [[OIDExternalUserAgentIOS alloc]
      initWithPresentingViewController:rootViewController];
}

- (UIViewController *)rootViewController {
  if (@available(iOS 13, *)) {
    // Prefer the key window, but don't rely on there being one: an app can
    // have no key window, or one without a root view controller (e.g. a
    // window created by another SDK). Fall back to any visible window with a
    // root view controller, checking foreground scenes first.
    NSArray<UIWindowScene *> *scenes = [self windowScenesByActivationState];
    for (UIWindowScene *scene in scenes) {
      for (UIWindow *window in scene.windows) {
        if (window.isKeyWindow && !window.isHidden &&
            window.rootViewController) {
          return window.rootViewController;
        }
      }
    }
    for (UIWindowScene *scene in scenes) {
      for (UIWindow *window in scene.windows) {
        if (!window.isHidden && window.rootViewController) {
          return window.rootViewController;
        }
      }
    }
  }
  return [UIApplication sharedApplication].delegate.window.rootViewController;
}

- (NSArray<UIWindowScene *> *)
    windowScenesByActivationState API_AVAILABLE(ios(13)) {
  NSMutableArray<UIWindowScene *> *scenes = [NSMutableArray array];
  for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
    if ([scene isKindOfClass:[UIWindowScene class]]) {
      [scenes addObject:(UIWindowScene *)scene];
    }
  }
  // UISceneActivationState values are ordered from foreground active (0)
  // to background (2).
  [scenes sortUsingComparator:^NSComparisonResult(UIWindowScene *a,
                                                  UIWindowScene *b) {
    return [@(a.activationState) compare:@(b.activationState)];
  }];
  return scenes;
}

@end
