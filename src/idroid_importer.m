// SPDX-License-Identifier: GPL-3.0-or-later
//
// iAuth authorization importer: a small standalone UIKit app in
// /var/jb/Applications.  It only presents a file picker and calls the
// idroid-fairplayd loopback API (127.0.0.1:6968); the root daemon owns the
// private key files and the actual decryption.  No entitlements or root are
// needed in this app.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

static NSString *const kIDroidFairPlayService = @"http://127.0.0.1:6968";
static const NSUInteger kIDroidMaxImportBytes = 16u * 1024u * 1024u;

static UILabel *IDroidMakeLabel(NSString *text, UIFont *font, UIColor *color) {
  UILabel *label = [[UILabel alloc] init];
  label.text = text;
  label.font = font;
  label.textColor = color;
  label.numberOfLines = 0;
  label.translatesAutoresizingMaskIntoConstraints = NO;
  return label;
}

static UIButton *IDroidMakeButton(NSString *title, UIColor *color) {
  UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
  [button setTitle:title forState:UIControlStateNormal];
  [button setTitleColor:color forState:UIControlStateNormal];
  button.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline];
  button.layer.cornerRadius = 12;
  button.layer.borderWidth = 1;
  button.layer.borderColor = color.CGColor;
  button.translatesAutoresizingMaskIntoConstraints = NO;
  return button;
}

@interface IDroidFairPlayImportViewController : UIViewController <UIDocumentPickerDelegate>
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UILabel *detailLabel;
@property (nonatomic, strong) UIButton *chooseButton;
@property (nonatomic, strong) UIButton *refreshButton;
@property (nonatomic, strong) UIButton *eraseButton;
@property (nonatomic, assign) BOOL busy;
@property (nonatomic, assign) BOOL available;
@property (nonatomic, assign) BOOL pendingPresentPicker;
@property (nonatomic, strong) NSURL *pendingImportURL;
- (void)presentFilePicker;
- (void)importFileAtURL:(NSURL *)url;
@end

@implementation IDroidFairPlayImportViewController

- (instancetype)init {
  self = [super initWithNibName:nil bundle:nil];
  if (self) {
    self.title = @"iAuth";
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(applicationDidBecomeActive:)
                                                 name:UIApplicationDidBecomeActiveNotification
                                               object:nil];
  }
  return self;
}

- (void)dealloc {
  [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)viewDidLoad {
  [super viewDidLoad];
  self.view.backgroundColor = [UIColor systemGroupedBackgroundColor];
  self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;

  UIScrollView *scroll = [[UIScrollView alloc] init];
  scroll.translatesAutoresizingMaskIntoConstraints = NO;
  scroll.alwaysBounceVertical = YES;
  [self.view addSubview:scroll];

  UIStackView *stack = [[UIStackView alloc] init];
  stack.translatesAutoresizingMaskIntoConstraints = NO;
  stack.axis = UILayoutConstraintAxisVertical;
  stack.spacing = 16;
  stack.alignment = UIStackViewAlignmentFill;
  [scroll addSubview:stack];

  UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
  [NSLayoutConstraint activateConstraints:@[
    [scroll.topAnchor constraintEqualToAnchor:safe.topAnchor],
    [scroll.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor],
    [scroll.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor],
    [scroll.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor],
  ]];
  [NSLayoutConstraint activateConstraints:@[
    [stack.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:16],
    [stack.leadingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.leadingAnchor constant:16],
    [stack.trailingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.trailingAnchor constant:-16],
    [stack.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-24],
    [stack.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-32],
  ]];

  UIView *statusCard = [[UIView alloc] init];
  statusCard.translatesAutoresizingMaskIntoConstraints = NO;
  statusCard.backgroundColor = [UIColor secondarySystemGroupedBackgroundColor];
  statusCard.layer.cornerRadius = 14;
  statusCard.directionalLayoutMargins = NSDirectionalEdgeInsetsMake(16, 16, 16, 16);

  self.statusLabel = IDroidMakeLabel(@"正在检查授权状态…", [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline],
                                     [UIColor labelColor]);
  self.detailLabel = IDroidMakeLabel(@" ", [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote],
                                     [UIColor secondaryLabelColor]);

  UIStackView *statusStack = [[UIStackView alloc] initWithArrangedSubviews:@[self.statusLabel, self.detailLabel]];
  statusStack.translatesAutoresizingMaskIntoConstraints = NO;
  statusStack.axis = UILayoutConstraintAxisVertical;
  statusStack.spacing = 6;
  [statusCard addSubview:statusStack];
  [NSLayoutConstraint activateConstraints:@[
    [statusStack.topAnchor constraintEqualToAnchor:statusCard.layoutMarginsGuide.topAnchor],
    [statusStack.leadingAnchor constraintEqualToAnchor:statusCard.layoutMarginsGuide.leadingAnchor],
    [statusStack.trailingAnchor constraintEqualToAnchor:statusCard.layoutMarginsGuide.trailingAnchor],
    [statusStack.bottomAnchor constraintEqualToAnchor:statusCard.layoutMarginsGuide.bottomAnchor],
  ]];
  [stack addArrangedSubview:statusCard];

  self.chooseButton = IDroidMakeButton(@"选择授权文件…", [UIColor systemBlueColor]);
  [self.chooseButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
  self.chooseButton.backgroundColor = [UIColor systemBlueColor];
  self.chooseButton.layer.borderWidth = 0;
  [self.chooseButton addTarget:self action:@selector(chooseFileTapped) forControlEvents:UIControlEventTouchUpInside];
  [self.chooseButton.heightAnchor constraintEqualToConstant:48].active = YES;
  [stack addArrangedSubview:self.chooseButton];

  self.refreshButton = IDroidMakeButton(@"刷新状态", [UIColor systemBlueColor]);
  [self.refreshButton addTarget:self action:@selector(refreshTapped) forControlEvents:UIControlEventTouchUpInside];
  self.eraseButton = IDroidMakeButton(@"清除授权", [UIColor systemRedColor]);
  [self.eraseButton addTarget:self action:@selector(eraseTapped) forControlEvents:UIControlEventTouchUpInside];
  [self.refreshButton.heightAnchor constraintEqualToConstant:44].active = YES;
  [self.eraseButton.heightAnchor constraintEqualToConstant:44].active = YES;
  UIStackView *buttonRow = [[UIStackView alloc] initWithArrangedSubviews:@[self.refreshButton, self.eraseButton]];
  buttonRow.axis = UILayoutConstraintAxisHorizontal;
  buttonRow.spacing = 12;
  buttonRow.distribution = UIStackViewDistributionFillEqually;
  buttonRow.translatesAutoresizingMaskIntoConstraints = NO;
  [stack addArrangedSubview:buttonRow];

  UILabel *helpTitle = IDroidMakeLabel(@"如何准备授权", [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline],
                                       [UIColor labelColor]);
  [stack addArrangedSubview:helpTitle];

  NSString *help =
      @"需要与下载 App 相同的 Apple Account。\n\n"
      @"Mac 授权：在 Apple 芯片 Mac 上登录同一 Apple Account 并安装过至少一个 iPhone/iPad App，"
      @"使用 iOSStore 的 ipadownload-fpauth 或 ipatool-rs fairplay-export-auth 导出 .fpauth 文件。\n\n"
      @"iPhone 密钥：在已越狱 iPhone 上用 ipadecrypt 生成 16 字节 credential 文件。\n\n"
      @"点击“选择授权文件”导入，然后回到 App Store 重新下载要安装的加密 App。";
  UILabel *helpLabel = IDroidMakeLabel(help, [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote],
                                       [UIColor secondaryLabelColor]);
  [stack addArrangedSubview:helpLabel];

  UIButton *docsButton = IDroidMakeButton(@"查看使用说明", [UIColor systemBlueColor]);
  [docsButton addTarget:self action:@selector(openDocs) forControlEvents:UIControlEventTouchUpInside];
  [docsButton.heightAnchor constraintEqualToConstant:44].active = YES;
  [stack addArrangedSubview:docsButton];

  [self updateControls];
}

- (void)viewWillAppear:(BOOL)animated {
  [super viewWillAppear:animated];
  [self refreshStatus];
}

- (void)viewDidAppear:(BOOL)animated {
  [super viewDidAppear:animated];
  [self runPendingActionIfReady];
}

- (void)runPendingActionIfReady {
  if (self.busy || self.presentedViewController || !self.viewIfLoaded.window) return;
  if (self.pendingImportURL) {
    NSURL *url = self.pendingImportURL;
    self.pendingImportURL = nil;
    self.pendingPresentPicker = NO;
    [self importFileAtURL:url];
    return;
  }
  if (self.pendingPresentPicker) {
    self.pendingPresentPicker = NO;
    [self presentFilePicker];
  }
}

- (void)applicationDidBecomeActive:(NSNotification *)notification {
  (void)notification;
  if (!self.busy) [self refreshStatus];
}

- (void)updateControls {
  BOOL idle = !self.busy;
  self.chooseButton.enabled = idle;
  self.refreshButton.enabled = idle;
  self.eraseButton.enabled = idle && self.available;
  self.chooseButton.alpha = idle ? 1.0 : 0.55;
  self.refreshButton.alpha = idle ? 1.0 : 0.55;
  self.eraseButton.alpha = (idle && self.available) ? 1.0 : 0.55;
}

- (void)setBusy:(BOOL)busy {
  _busy = busy;
  [self updateControls];
}

- (void)requestMethod:(NSString *)method
                 path:(NSString *)path
                 body:(NSData *)body
          contentType:(NSString *)contentType
           completion:(void (^)(NSDictionary *json, long status, NSError *error))completion {
  NSURL *url = [NSURL URLWithString:[kIDroidFairPlayService stringByAppendingString:path]];
  NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url
                                                          cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                      timeoutInterval:30.0];
  request.HTTPMethod = method;
  if (body) request.HTTPBody = body;
  if (contentType.length) [request setValue:contentType forHTTPHeaderField:@"Content-Type"];
  [request setValue:@"application/json" forHTTPHeaderField:@"Accept"];

  NSURLSessionDataTask *task = [[NSURLSession sharedSession]
      dataTaskWithRequest:request
        completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
          long status = [response isKindOfClass:[NSHTTPURLResponse class]]
                            ? (long)[(NSHTTPURLResponse *)response statusCode]
                            : 0;
          id object = nil;
          if (data.length) object = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
          NSDictionary *json = [object isKindOfClass:[NSDictionary class]] ? (NSDictionary *)object : nil;
          dispatch_async(dispatch_get_main_queue(), ^{ completion(json, status, error); });
        }];
  [task resume];
}

- (void)refreshStatus {
  if (self.busy) return;
  self.busy = YES;
  self.statusLabel.text = @"正在检查授权状态…";
  __weak typeof(self) weakSelf = self;
  [self requestMethod:@"GET"
                  path:@"/v1/fairplay/status"
                  body:nil
           contentType:nil
            completion:^(NSDictionary *json, long status, NSError *error) {
              typeof(self) self = weakSelf;
              if (!self) return;
              self.busy = NO;
              if (error || status != 200 || !json) {
                self.available = NO;
                self.statusLabel.text = @"无法连接 idroid-fairplayd";
                NSString *reason = error.localizedDescription ?: @"请确认已安装并重启 iDroid。";
                self.detailLabel.text = [reason stringByAppendingString:@"\n若刚安装本包，请先重启 iDroid。"];
                [self updateControls];
                [self runPendingActionIfReady];
                return;
              }
              BOOL authorization = [json[@"authorization"] boolValue];
              NSInteger credentials = [json[@"credentials"] integerValue];
              BOOL available = [json[@"available"] boolValue];
              self.available = available;
              self.statusLabel.text = available ? @"授权已导入" : @"尚未导入授权";
              NSMutableArray<NSString *> *parts = [NSMutableArray array];
              if (authorization) [parts addObject:@"Mac 授权（.fpauth）"];
              if (credentials > 0) [parts addObject:[NSString stringWithFormat:@"iPhone 密钥 × %ld", (long)credentials]];
              if (parts.count == 0) [parts addObject:@"请选择 .fpauth 或 16 字节 credential 文件。"];
              if ([json[@"authorization_error"] isKindOfClass:[NSString class]] &&
                  [(NSString *)json[@"authorization_error"] length] > 0) {
                [parts addObject:[NSString stringWithFormat:@"授权文件无效：%@", json[@"authorization_error"]]];
              }
              self.detailLabel.text = [parts componentsJoinedByString:@"\n"];
              [self updateControls];
              [self runPendingActionIfReady];
            }];
}

- (void)chooseFileTapped {
  [self presentFilePicker];
}

- (void)presentFilePicker {
  if (self.busy || self.presentedViewController || !self.viewIfLoaded.window) {
    self.pendingPresentPicker = YES;
    return;
  }
  UIDocumentPickerViewController *picker =
      [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeData] asCopy:YES];
  picker.delegate = self;
  picker.allowsMultipleSelection = NO;
  [self presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller
    didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
  (void)controller;
  NSURL *url = urls.firstObject;
  if (url) [self importFileAtURL:url];
}

- (void)cleanupTempCopyIfOwned:(NSURL *)url {
  if (!url.isFileURL) return;
  NSString *tmpRoot = [[NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES]
                           .URLByStandardizingPath.path stringByAppendingString:@"/"];
  NSString *filePath = url.URLByStandardizingPath.path;
  if (tmpRoot.length > 1 && [filePath hasPrefix:tmpRoot]) {
    [[NSFileManager defaultManager] removeItemAtURL:url error:nil];
  }
}

- (void)importFileAtURL:(NSURL *)url {
  if (!url) return;
  if (self.busy) {
    self.pendingImportURL = url;
    return;
  }
  BOOL scoped = [url startAccessingSecurityScopedResource];
  NSNumber *size = nil;
  (void)[url getResourceValue:&size forKey:NSURLFileSizeKey error:nil];
  if (size && size.unsignedLongLongValue > kIDroidMaxImportBytes) {
    if (scoped) [url stopAccessingSecurityScopedResource];
    [self cleanupTempCopyIfOwned:url];
    [self alertTitle:@"文件太大" message:@"授权文件不能超过 16 MB。"];
    return;
  }
  NSError *readError = nil;
  NSData *data = [NSData dataWithContentsOfURL:url options:0 error:&readError];
  if (scoped) [url stopAccessingSecurityScopedResource];
  [self cleanupTempCopyIfOwned:url];
  if (!data.length) {
    [self alertTitle:@"无法读取文件" message:readError.localizedDescription ?: @"请选择一个可读的授权文件。"];
    return;
  }
  if (data.length > kIDroidMaxImportBytes) {
    [self alertTitle:@"文件太大" message:@"授权文件不能超过 16 MB。"];
    return;
  }
  [self performImportData:data];
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
  (void)controller;
}

- (void)performImportData:(NSData *)data {
  if (self.busy) return;
  self.busy = YES;
  self.statusLabel.text = @"正在导入授权…";
  __weak typeof(self) weakSelf = self;
  [self requestMethod:@"POST"
                  path:@"/v1/fairplay/import?replace=1"
                  body:data
           contentType:@"application/octet-stream"
            completion:^(NSDictionary *json, long status, NSError *error) {
              typeof(self) self = weakSelf;
              if (!self) return;
              self.busy = NO;
              if (status == 200 && [json[@"ok"] boolValue]) {
                NSString *kind = [json[@"kind"] isKindOfClass:[NSString class]] ? json[@"kind"] : @"";
                NSString *message = [kind isEqualToString:@"credential"] ? @"已导入 iPhone 密钥。"
                                                                           : @"已导入 Mac 授权（.fpauth）。";
                [self alertTitle:@"导入成功" message:message then:^{ [self refreshStatus]; }];
              } else {
                NSString *reason = [json[@"error"] isKindOfClass:[NSString class]]
                                       ? json[@"error"]
                                       : (error.localizedDescription ?: @"请确认 idroid-fairplayd 正在运行。");
                [self alertTitle:@"导入失败" message:reason then:^{ [self refreshStatus]; }];
              }
            }];
}

- (void)eraseTapped {
  UIAlertController *alert =
      [UIAlertController alertControllerWithTitle:@"清除 FairPlay 授权？"
                                          message:@"将删除本机保存的 .fpauth / iPhone 密钥，并清空已解密的临时 IPA。之后需要重新导入。"
                                   preferredStyle:UIAlertControllerStyleAlert];
  [alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
  __weak typeof(self) weakSelf = self;
  [alert addAction:[UIAlertAction actionWithTitle:@"清除"
                                            style:UIAlertActionStyleDestructive
                                          handler:^(UIAlertAction *action) {
                                            (void)action;
                                            [weakSelf performErase];
                                          }]];
  [self presentViewController:alert animated:YES completion:nil];
}

- (void)performErase {
  if (self.busy) return;
  self.busy = YES;
  __weak typeof(self) weakSelf = self;
  NSData *body = [@"{}" dataUsingEncoding:NSUTF8StringEncoding];
  [self requestMethod:@"POST"
                  path:@"/v1/fairplay/erase"
                  body:body
           contentType:@"application/json"
            completion:^(NSDictionary *json, long status, NSError *error) {
              typeof(self) self = weakSelf;
              if (!self) return;
              self.busy = NO;
              if (status == 200) {
                [self alertTitle:@"已清除授权" message:@"重新导入授权后才能解密新的 App。" then:^{ [self refreshStatus]; }];
              } else {
                NSString *reason = [json[@"error"] isKindOfClass:[NSString class]]
                                       ? json[@"error"]
                                       : (error.localizedDescription ?: @"请确认 idroid-fairplayd 正在运行。");
                [self alertTitle:@"清除失败" message:reason then:^{ [self refreshStatus]; }];
              }
            }];
}

- (void)refreshTapped {
  [self refreshStatus];
}

- (void)openDocs {
  NSURL *url = [NSURL URLWithString:@"https://github.com/tiann/iauth/blob/main/README.md"];
  if (url) [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:nil];
}

- (void)alertTitle:(NSString *)title message:(NSString *)message then:(void (^)(void))then {
  UIAlertController *alert = [UIAlertController alertControllerWithTitle:title
                                                                 message:message
                                                          preferredStyle:UIAlertControllerStyleAlert];
  [alert addAction:[UIAlertAction actionWithTitle:@"好"
                                            style:UIAlertActionStyleDefault
                                          handler:^(UIAlertAction *action) {
                                            (void)action;
                                            if (then) then();
                                          }]];
  [self presentViewController:alert animated:YES completion:nil];
}

- (void)alertTitle:(NSString *)title message:(NSString *)message {
  [self alertTitle:title message:message then:nil];
}

@end

@interface IDroidFairPlayImportAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation IDroidFairPlayImportAppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
  (void)application;
  (void)launchOptions;
  return YES;
}

@end

@interface IDroidFairPlayImportSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (nonatomic, strong) UIWindow *window;
@property (nonatomic, strong) IDroidFairPlayImportViewController *controller;
@end

@implementation IDroidFairPlayImportSceneDelegate

- (void)scene:(UIScene *)scene
    willConnectToSession:(UISceneSession *)session
                 options:(UISceneConnectionOptions *)connectionOptions {
  (void)session;
  if (![scene isKindOfClass:[UIWindowScene class]]) return;
  self.controller = [[IDroidFairPlayImportViewController alloc] init];
  UINavigationController *navigation =
      [[UINavigationController alloc] initWithRootViewController:self.controller];
  self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
  self.window.rootViewController = navigation;
  [self.window makeKeyAndVisible];
  if (connectionOptions.URLContexts.count) {
    NSSet<UIOpenURLContext *> *contexts = connectionOptions.URLContexts;
    dispatch_async(dispatch_get_main_queue(), ^{ [self handleURLContexts:contexts]; });
  }
}

- (void)handleURLContexts:(NSSet<UIOpenURLContext *> *)URLContexts {
  for (UIOpenURLContext *context in URLContexts) {
    NSURL *url = context.URL;
    if ([url.scheme.lowercaseString isEqualToString:@"idroidappleauth"]) {
      [self.controller presentFilePicker];
      break;
    }
    if (url.isFileURL) {
      [self.controller importFileAtURL:url];
      break;
    }
  }
}

- (void)scene:(UIScene *)scene openURLContexts:(NSSet<UIOpenURLContext *> *)URLContexts {
  (void)scene;
  [self handleURLContexts:URLContexts];
}

@end

int main(int argc, char *argv[]) {
  @autoreleasepool {
    return UIApplicationMain(argc, argv, nil, NSStringFromClass([IDroidFairPlayImportAppDelegate class]));
  }
}
