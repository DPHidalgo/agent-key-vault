//! On a Mac, a notice of our own hangs from the menu bar icon. It never takes the keyboard by itself, and using it
//! doesn't bring the app to the front. The page in it, `notice.html`, says how big it is and when it's done.

use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    sync::Mutex,
};

use block2::RcBlock;
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, rc::Retained};
use objc2_app_kit::{
    NSAutoresizingMaskOptions, NSBackingStoreType, NSBezierPath, NSColor, NSPanel, NSScreen, NSSound, NSStatusWindowLevel, NSView, NSVisualEffectBlendingMode,
    NSVisualEffectMaterial, NSVisualEffectState, NSVisualEffectView, NSWindowCollectionBehavior, NSWindowOrderingMode, NSWindowStyleMask, NSWorkspace,
};
use objc2_foundation::{NSArray, NSNumber, NSPoint, NSRect, NSSize, NSString};
use objc2_quartz_core::{
    CAAnimation, CAAnimationGroup, CABasicAnimation, CALayer, CAMediaTiming, CAMediaTimingFunction, CAShapeLayer, CATransaction, kCAFillModeForwards,
    kCAFillRuleEvenOdd,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder, window::Color};

use super::{About, Notice};
use crate::windows::{FAR_AWAY, REQUESTS, awake, is_ours, is_test};

const WIDTH: f64 = 348.0;
const ROUND: f64 = 24.0;
/// From the menu bar, and from the sides of the screen.
const GAP: NSSize = NSSize::new(12.0, 8.0);
/// Room for the shadow around it.
const MARGIN: f64 = 90.0;
/// Opacity, blur and how far down: one that lifts it, one that grounds it and a thin edge.
const SHADOWS: [(f32, f64, f64); 3] = [(0.42, 30.0, 22.0), (0.16, 9.0, 6.0), (0.3, 0.6, 0.0)];

/// Something that only has to be read.
#[derive(Serialize, Clone)]
pub struct News {
    title: String,
    text: String,
    page: &'static str,
    link: Option<PathBuf>,
}

static NEWS: Mutex<Vec<News>> = Mutex::new(Vec::new());

define_class!(
    // SAFETY: panels can be subclassed, and this type doesn't implement Drop.
    #[unsafe(super(NSPanel))]
    #[thread_kind = MainThreadOnly]
    #[name = "AgentKeyVaultNotice"]
    #[ivars = Cell<bool>]
    struct Panel;

    impl Panel {
        /// Only while it has something to type in. Otherwise a click leaves the keyboard where it was.
        #[unsafe(method(canBecomeKeyWindow))]
        fn can_become_key(&self) -> bool {
            self.ivars().get()
        }
    }
);

struct Hanging {
    panel: Retained<Panel>,
    /// The page is on top of it.
    glass: Retained<NSView>,
    /// The system's shadow doesn't follow the glass while it moves, so this one is in a window of its own that ignores clicks.
    shade: Retained<NSView>,
    is_out: Cell<bool>,
    wants_keyboard: Cell<bool>,
    /// Where the icon and its screen were when it appeared. The icon moves a little when its number changes, but the notice doesn't.
    place: Cell<Option<(NSRect, NSRect)>>,
    /// Where the icon is, across the notice.
    root: Cell<f64>,
}

thread_local! {
    static HANGING: RefCell<Option<Hanging>> = const { RefCell::new(None) };
}

pub fn start(_: &AppHandle) {}

pub fn show(app: &AppHandle, notice: Notice) {
    if let About::News { page, link } = notice.about {
        NEWS.lock().unwrap_or_else(|p| p.into_inner()).push(News { title: notice.title, text: notice.text, page, link });
    }
    if notice.sound && !is_test() {
        let _ = app.run_on_main_thread(|| {
            NSSound::soundNamed(&NSString::from_str("Glass")).inspect(|sound| _ = sound.play());
        });
    }
    open(app, false);
}

/// The page notices by itself.
pub fn remove(_: &str) {}

pub fn are_blocked() -> bool {
    false
}

pub fn take_news() -> Vec<News> {
    std::mem::take(&mut NEWS.lock().unwrap_or_else(|p| p.into_inner()))
}

/// Has the page show what's waiting. `focus` is true only when the person asked for it.
pub fn open(app: &AppHandle, focus: bool) {
    let app = app.clone();
    let _ = app.clone().run_on_main_thread(move || {
        if app.get_webview_window(REQUESTS).is_some() {
            with(|hanging| hanging.wants_keyboard.set(focus));
            let _ = app.emit_to(REQUESTS, "notice", ());
            return;
        }
        let page = awake(WebviewWindowBuilder::new(&app, REQUESTS, WebviewUrl::App("notice.html".into())))
            .inner_size(WIDTH, WIDTH)
            .background_color(Color(0, 0, 0, 0))
            .accept_first_mouse(true)
            .decorations(false)
            .visible(false)
            .focused(false)
            .on_navigation(is_ours)
            .build();
        if let Ok(page) = page {
            let _ = page.with_webview(move |view| {
                // SAFETY: Tauri runs this on the main thread, and that view lives as long as its window, which never closes.
                HANGING.set(unsafe { hang(&*view.inner().cast(), focus) });
            });
        }
    });
}

/// Shows it, or fits it to what the page has now.
pub fn fit(app: &AppHandle, width: f64, height: f64, has_fields: bool) {
    let app = app.clone();
    let _ = app.clone().run_on_main_thread(move || {
        let icon = at_icon(&app, true);
        with(|hanging| hanging.fit(icon, NSSize::new(width, height), has_fields));
    });
}

pub fn close(app: &AppHandle) {
    let app = app.clone();
    let _ = app.clone().run_on_main_thread(move || {
        at_icon(&app, false);
        with(|hanging| hanging.leave());
    });
}

fn with(action: impl FnOnce(&Hanging)) {
    HANGING.with_borrow(|hanging| {
        if let Some(hanging) = hanging {
            action(hanging);
        }
    });
}

/// Lights the menu bar icon up, and says where it is and what its screen has free.
fn at_icon(app: &AppHandle, is_lit: bool) -> Option<(NSRect, NSRect)> {
    let found = app.tray_by_id("tray")?.with_inner_tray_icon(move |tray| {
        let button = tray.ns_status_item()?.button(MainThreadMarker::new()?)?;
        button.highlight(is_lit);
        let window = button.window()?;
        Some((window.frame(), window.screen()?.visibleFrame()))
    });
    found.ok()?
}

/// Moves the page from its window to a panel, the only kind of window that can be used while another app stays in front.
///
/// # Safety
/// `page` is a view in a window, and this is the main thread.
unsafe fn hang(page: &NSView, focus: bool) -> Option<Hanging> {
    let main = MainThreadMarker::new()?;
    // SAFETY: as above.
    let page = unsafe { page.superview() }?;
    let area = NSRect::new(NSPoint::ZERO, NSSize::new(WIDTH, WIDTH));
    let (style, backing) = (NSWindowStyleMask::Borderless | NSWindowStyleMask::NonactivatingPanel, NSBackingStoreType::Buffered);
    let panel = Panel::alloc(main).set_ivars(Cell::new(false));
    // SAFETY: calls the panel's plain initializer.
    let panel: Retained<Panel> = unsafe { msg_send![super(panel), initWithContentRect: area, styleMask: style, backing: backing, defer: false] };
    let below = NSPanel::initWithContentRect_styleMask_backing_defer(NSPanel::alloc(main), area, style, backing, false);
    for window in [&**panel, &*below] {
        // SAFETY: `HANGING` keeps them for as long as the app runs.
        unsafe { window.setReleasedWhenClosed(false) };
        window.setLevel(NSStatusWindowLevel);
        window.setHidesOnDeactivate(false);
        window.setCollectionBehavior(
            NSWindowCollectionBehavior::CanJoinAllSpaces | NSWindowCollectionBehavior::FullScreenAuxiliary | NSWindowCollectionBehavior::Stationary,
        );
        window.setOpaque(false);
        window.setBackgroundColor(Some(&NSColor::clearColor()));
        window.setHasShadow(false);
    }
    panel.setTitle(&NSString::from_str("Agent Key Vault"));
    below.setIgnoresMouseEvents(true);

    let fills = NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable;
    let glass = NSVisualEffectView::initWithFrame(NSVisualEffectView::alloc(main), area);
    glass.setMaterial(NSVisualEffectMaterial::Popover);
    glass.setBlendingMode(NSVisualEffectBlendingMode::BehindWindow);
    glass.setState(NSVisualEffectState::Active);
    page.removeFromSuperview();
    page.setFrame(area);
    page.setAutoresizingMask(fills);
    glass.addSubview(&page);
    let glass = Retained::into_super(glass);
    let shade = NSView::initWithFrame(NSView::alloc(main), area);
    for (window, view) in [(&**panel, &glass), (&*below, &shade)] {
        view.setWantsLayer(true);
        window.setContentView(Some(view));
    }
    glass.layer()?.setMasksToBounds(true);
    // SAFETY: neither of them ever closes.
    unsafe { panel.addChildWindow_ordered(&below, NSWindowOrderingMode::Below) };
    Some(Hanging { panel, glass, shade, is_out: Cell::new(false), wants_keyboard: Cell::new(focus), place: Cell::new(None), root: Cell::new(0.0) })
}

impl Hanging {
    fn fit(&self, icon: Option<(NSRect, NSRect)>, size: NSSize, has_fields: bool) {
        let Some(main) = MainThreadMarker::new() else { return };
        let icon = if self.is_out.get() { self.place.get() } else { icon };
        self.place.set(icon);
        // Without an icon to hang from, it goes where the system's own notifications do.
        let free = icon.map(|(_, free)| free).or_else(|| NSScreen::screens(main).firstObject().map(|s| s.visibleFrame())).unwrap_or(NSRect::ZERO);
        let middle = icon.map_or(free.max().x, |(icon, _)| icon.mid().x);
        let left = (middle - size.width / 2.0).min(free.max().x - size.width - GAP.width).max(free.origin.x + GAP.width);
        let mut origin = NSPoint::new(left.round(), free.max().y - GAP.height - size.height);
        if is_test() {
            origin.x = FAR_AWAY;
        }
        self.root.set((middle - left).clamp(0.0, size.width));

        let had_keyboard = self.panel.isKeyWindow();
        self.panel.ivars().set(has_fields);
        self.panel.setFrame_display(NSRect::new(origin, size), true);
        self.cast_shadow(NSRect::new(origin, size));
        if !self.is_out.replace(true) {
            self.panel.orderFrontRegardless();
            self.animate(true);
        } else if had_keyboard && !has_fields {
            // Gives the keyboard back to whoever had it.
            self.panel.orderOut(None);
            self.panel.orderFrontRegardless();
        }
        if self.wants_keyboard.take() && has_fields {
            self.panel.makeKeyAndOrderFront(None);
        }
    }

    fn leave(&self) {
        if self.is_out.replace(false) {
            self.panel.ivars().set(false);
            self.animate(false);
        }
    }

    /// Around the glass, but not under it, where it would darken it.
    fn cast_shadow(&self, notice: NSRect) {
        let area = NSRect::new(NSPoint::ZERO, NSSize::new(notice.size.width + 2.0 * MARGIN, notice.size.height + 2.0 * MARGIN));
        let round = ROUND.min(notice.size.height / 2.0);
        let glass = NSRect::new(NSPoint::new(MARGIN, MARGIN), notice.size);
        let shape = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(glass, round, round);
        let around = NSBezierPath::bezierPathWithRect(area);
        around.appendBezierPath(&shape);
        CATransaction::begin();
        CATransaction::setDisableActions(true);
        if let Some(window) = self.shade.window() {
            window.setFrame_display(NSRect::new(NSPoint::new(notice.origin.x - MARGIN, notice.origin.y - MARGIN), area.size), true);
        }
        if let Some(layer) = self.glass.layer() {
            layer.setCornerRadius(round);
        }
        if let Some(layer) = self.shade.layer() {
            let shadows = SHADOWS.map(|(opacity, blur, down)| {
                let shadow = CALayer::new();
                shadow.setShadowPath(Some(&shape.CGPath()));
                shadow.setShadowOpacity(opacity);
                shadow.setShadowRadius(blur);
                shadow.setShadowOffset(NSSize::new(0.0, -down));
                shadow
            });
            let outside = CAShapeLayer::new();
            outside.setPath(Some(&around.CGPath()));
            // SAFETY: a constant of the system, and a layer that isn't used anywhere else.
            unsafe {
                outside.setFillRule(kCAFillRuleEvenOdd);
                layer.setSublayers(Some(&NSArray::from_retained_slice(&shadows)));
                layer.setMask(Some(&outside));
            }
        }
        CATransaction::commit();
    }

    /// Grows from the icon, or goes back to it.
    fn animate(&self, is_coming: bool) {
        let is_calm = NSWorkspace::sharedWorkspace().accessibilityDisplayShouldReduceMotion();
        let (across, down, lift) = if is_calm {
            (1.0, 1.0, 0.0)
        } else if is_coming {
            (0.55, 0.4, 16.0)
        } else {
            (0.4, 0.25, 20.0)
        };
        let (seconds, curve) = if is_coming { (0.52, [0.22, 1.0, 0.36, 1.0]) } else { (0.3, [0.5, 0.0, 0.8, 0.3]) };
        CATransaction::begin();
        if !is_coming {
            let hide = RcBlock::new(|| {
                with(|hanging| {
                    if !hanging.is_out.get() {
                        hanging.panel.orderOut(None)
                    }
                })
            });
            // SAFETY: Core Animation runs it on the main thread, once.
            unsafe { CATransaction::setCompletionBlock(Some(&hide)) };
        }
        for (view, margin) in [(&self.glass, 0.0), (&self.shade, MARGIN)] {
            let Some(layer) = view.layer() else { continue };
            // Layers grow from their bottom left corner, so this keeps the point under the icon in its place.
            let (root, top) = (self.root.get() + margin, view.frame().size.height - margin);
            let changes = [
                ("transform.scale.x", across, 1.0),
                ("transform.scale.y", down, 1.0),
                ("transform.translation.x", root * (1.0 - across), 0.0),
                ("transform.translation.y", top * (1.0 - down) + lift, 0.0),
                ("opacity", 0.0, 1.0),
            ];
            let steps = changes.map(|(what, far, here)| {
                let step = CABasicAnimation::animationWithKeyPath(Some(&NSString::from_str(what)));
                let (from, to) = if is_coming { (far, here) } else { (here, far) };
                // SAFETY: all of these are numbers.
                unsafe {
                    step.setFromValue(Some(&NSNumber::new_f64(from)));
                    step.setToValue(Some(&NSNumber::new_f64(to)));
                }
                Retained::into_super(Retained::into_super(step))
            });
            let together = CAAnimationGroup::new();
            together.setAnimations(Some(&NSArray::<CAAnimation>::from_retained_slice(&steps)));
            together.setDuration(seconds);
            let [a, b, c, d] = curve;
            together.setTimingFunction(Some(&CAMediaTimingFunction::functionWithControlPoints(a, b, c, d)));
            // It stays away until its window is hidden.
            together.setRemovedOnCompletion(is_coming);
            // SAFETY: a constant of the system.
            together.setFillMode(unsafe { kCAFillModeForwards });
            layer.addAnimation_forKey(&together, Some(&NSString::from_str("moves")));
        }
        CATransaction::commit();
    }
}
