use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};

use block2::{DynBlock, RcBlock};
use objc2::{
    AnyThread, DefinedClass, define_class, msg_send,
    rc::Retained,
    runtime::{Bool, NSObject, NSObjectProtocol, ProtocolObject},
};
use objc2_foundation::{NSArray, NSBundle, NSError, NSSet, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotification, UNNotificationAction, UNNotificationActionOptions, UNNotificationCategory,
    UNNotificationCategoryOptions, UNNotificationPresentationOptions, UNNotificationRequest, UNNotificationResponse, UNNotificationSound,
    UNUserNotificationCenter, UNUserNotificationCenterDelegate,
};
use tauri::AppHandle;

use super::Notice;

static BLOCKED: AtomicBool = AtomicBool::new(true);
const SIMPLE: &str = "simple";

define_class!(
    // SAFETY: NSObject has no rules for subclasses, and this type doesn't implement Drop.
    #[unsafe(super(NSObject))]
    #[name = "AgentKeyVaultNotifications"]
    #[ivars = AppHandle]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl UNUserNotificationCenterDelegate for Delegate {
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn will_present(&self, _: &UNUserNotificationCenter, _: &UNNotification, done: &DynBlock<dyn Fn(UNNotificationPresentationOptions)>) {
            done.call((UNNotificationPresentationOptions::Banner | UNNotificationPresentationOptions::List | UNNotificationPresentationOptions::Sound,));
        }

        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn did_receive(&self, _: &UNUserNotificationCenter, response: &UNNotificationResponse, done: &DynBlock<dyn Fn()>) {
            let id = response.notification().request().identifier().to_string();
            let action = response.actionIdentifier().to_string();
            if action != "com.apple.UNNotificationDismissActionIdentifier" {
                let app = self.ivars().clone();
                std::thread::spawn(move || super::clicked(&app, &id, &action));
            }
            done.call(());
        }
    }
);

/// Notifications only work from an app bundle; anywhere else the system call crashes.
fn center() -> Option<Retained<UNUserNotificationCenter>> {
    NSBundle::mainBundle().bundleIdentifier()?;
    Some(UNUserNotificationCenter::currentNotificationCenter())
}

pub fn start(app: &AppHandle) {
    static DELEGATE: OnceLock<usize> = OnceLock::new();
    let Some(center) = center() else { return };
    let delegate = Delegate::alloc().set_ivars(app.clone());
    // SAFETY: calls NSObject's plain initializer.
    let delegate: Retained<Delegate> = unsafe { msg_send![super(delegate), init] };
    center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    // The center doesn't keep its delegate alive, so keep it for as long as the app runs.
    DELEGATE.get_or_init(|| Retained::into_raw(delegate) as usize);

    let action =
        |id: &str, title: &str, options| UNNotificationAction::actionWithIdentifier_title_options(&NSString::from_str(id), &NSString::from_str(title), options);
    let actions = NSArray::from_retained_slice(&[
        action("allow", "Allow Once", UNNotificationActionOptions::AuthenticationRequired),
        action("refuse", "Refuse", UNNotificationActionOptions::empty()),
    ]);
    let simple = UNNotificationCategory::categoryWithIdentifier_actions_intentIdentifiers_options(
        &NSString::from_str(SIMPLE),
        &actions,
        &NSArray::new(),
        UNNotificationCategoryOptions::empty(),
    );
    center.setNotificationCategories(&NSSet::from_retained_slice(&[simple]));
    let done = RcBlock::new(|is_allowed: Bool, _: *mut NSError| BLOCKED.store(!is_allowed.as_bool(), Ordering::Relaxed));
    center.requestAuthorizationWithOptions_completionHandler(UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound, &done);
}

pub fn show(_: &AppHandle, notice: Notice) {
    let Some(center) = center() else { return };
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(&notice.title));
    content.setBody(&NSString::from_str(&notice.text));
    if notice.sound {
        content.setSound(Some(&UNNotificationSound::defaultSound()));
    }
    if notice.can_allow {
        content.setCategoryIdentifier(&NSString::from_str(SIMPLE));
    }
    let id = if notice.id.is_empty() { "notice" } else { &notice.id };
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(&NSString::from_str(id), &content, None);
    let done = RcBlock::new(|error: *mut NSError| BLOCKED.store(!error.is_null(), Ordering::Relaxed));
    center.addNotificationRequest_withCompletionHandler(&request, Some(&done));
}

pub fn remove(id: &str) {
    if let Some(center) = center() {
        center.removeDeliveredNotificationsWithIdentifiers(&NSArray::from_retained_slice(&[NSString::from_str(id)]));
    }
}

pub fn are_blocked() -> bool {
    BLOCKED.load(Ordering::Relaxed)
}
