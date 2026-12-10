// DiskspaceNotify — the native notification helper inside DiskspaceWatch.app.
//
// `osascript display notification` cannot carry buttons and macOS attributes
// it to Script Editor. Buttons need UNUserNotificationCenter, which needs an
// app bundle with its own identifier; this is that app.
//
// It stays thin. Rust decides what each notification says and which actions
// it offers; this helper posts them and, when the user clicks, hands the
// notification id and action id back to the `diskspace` CLI, which looks the
// action up in its own record and rechecks before doing anything.
//
// Modes:
//   --selftest     Print a JSON report; registers and posts nothing.
//   --authorize    Ask for notification permission and print the result.
//   --post         Post one notification:
//                    --id ID --title T --body B [--action ACTION_ID::Title]...
//   (no arguments) Launched by macOS for a click: relay it and exit.
//
// `Contents/Resources/diskspace-notify.json` holds {"cli": "/abs/path",
// "state_dir": "/abs/path" (optional), "dry_run": bool}. The helper never
// searches $PATH.

import AppKit
import Foundation
import UserNotifications

let kCategoryPrefix = "diskspace."
let kKeptCategories = 20
let kResponseTimeout: TimeInterval = 20.0
let kRelayTimeout: TimeInterval = 900.0
let kPostTimeout: TimeInterval = 10.0

struct HelperConfig: Decodable {
    let cli: String
    let state_dir: String?
    let dry_run: Bool?
}

func loadConfig() -> HelperConfig? {
    guard let url = Bundle.main.url(forResource: "diskspace-notify", withExtension: "json"),
          let data = try? Data(contentsOf: url)
    else { return nil }
    return try? JSONDecoder().decode(HelperConfig.self, from: data)
}

func jsonOut(_ dict: [String: Any]) {
    if let data = try? JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys]),
       let text = String(data: data, encoding: .utf8) {
        print(text)
    }
}

func errorOut(_ text: String) {
    FileHandle.standardError.write(Data("diskspace-notify: \(text)\n".utf8))
}

func authorizationLabel(_ status: UNAuthorizationStatus) -> String {
    switch status {
    case .notDetermined: return "not_determined"
    case .denied: return "denied"
    case .authorized: return "authorized"
    case .provisional: return "provisional"
    @unknown default: return "unknown"
    }
}

func currentAuthorization() -> String {
    let sem = DispatchSemaphore(value: 0)
    var status = "unknown"
    UNUserNotificationCenter.current().getNotificationSettings { settings in
        status = authorizationLabel(settings.authorizationStatus)
        sem.signal()
    }
    _ = sem.wait(timeout: .now() + 5)
    return status
}

struct Args {
    var mode = "respond"
    var id = ""
    var title = ""
    var body = ""
    var actions: [(String, String)] = []
}

func parseArgs(_ argv: [String]) -> Args {
    var a = Args()
    var i = 0
    while i < argv.count {
        let arg = argv[i]
        func next() -> String {
            i += 1
            return i < argv.count ? argv[i] : ""
        }
        switch arg {
        case "--selftest": a.mode = "selftest"
        case "--authorize": a.mode = "authorize"
        case "--post": a.mode = "post"
        case "--id": a.id = next()
        case "--title": a.title = next()
        case "--body": a.body = next()
        case "--action":
            let spec = next()
            if let range = spec.range(of: "::") {
                a.actions.append((String(spec[..<range.lowerBound]), String(spec[range.upperBound...])))
            }
        default: break
        }
        i += 1
    }
    return a
}

/// Start the CLI for a click and return the running process. The CLI finds
/// the action in its own record, so nothing here decides what runs.
func relay(notificationId: String, action: String) -> Process? {
    guard let cfg = loadConfig() else {
        errorOut("no helper config; cannot relay \(action)")
        return nil
    }
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: cfg.cli)
    var arguments = ["notify-action", "--id", notificationId, "--action", action]
    if let dir = cfg.state_dir {
        arguments += ["--state-dir", dir]
    }
    if cfg.dry_run == true {
        arguments.append("--dry-run")
    }
    proc.arguments = arguments
    do {
        try proc.run()
        return proc
    } catch {
        errorOut("relay failed: \(error)")
        return nil
    }
}

final class Delegate: NSObject, UNUserNotificationCenterDelegate {
    var relayed: Process?
    var answered = false

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let id = response.notification.request.identifier
        switch response.actionIdentifier {
        case UNNotificationDismissActionIdentifier:
            break
        case UNNotificationDefaultActionIdentifier:
            relayed = relay(notificationId: id, action: "default")
        default:
            relayed = relay(notificationId: id, action: response.actionIdentifier)
        }
        completionHandler()
        answered = true
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound, .list])
    }
}

func runSelftest() -> Int32 {
    let cfg = loadConfig()
    jsonOut([
        "helper": "diskspace-notify",
        "bundle_id": Bundle.main.bundleIdentifier ?? "",
        "bundle_path": Bundle.main.bundlePath,
        "cli": cfg?.cli ?? "",
        "dry_run": cfg?.dry_run ?? false,
        "authorization": currentAuthorization(),
        "registered_anything": false,
        "posted_anything": false,
    ])
    return cfg == nil ? 3 : 0
}

func runAuthorize() -> Int32 {
    let sem = DispatchSemaphore(value: 0)
    var granted = false
    var errText = ""
    UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { ok, err in
        granted = ok
        if let err = err { errText = err.localizedDescription }
        sem.signal()
    }
    _ = sem.wait(timeout: .now() + 60)
    jsonOut(["granted": granted, "authorization": currentAuthorization(), "error": errText])
    return granted ? 0 : 1
}

/// Register this notification's own category beside the recent ones (so
/// older notifications keep their buttons), then post it.
func runPost(_ args: Args) -> Int32 {
    let center = UNUserNotificationCenter.current()
    let id = args.id.isEmpty ? UUID().uuidString : args.id
    let categoryId = kCategoryPrefix + id

    if !args.actions.isEmpty {
        let actions = args.actions.map { spec in
            UNNotificationAction(identifier: spec.0, title: spec.1, options: [])
        }
        let category = UNNotificationCategory(
            identifier: categoryId, actions: actions, intentIdentifiers: [], options: [])
        let sem = DispatchSemaphore(value: 0)
        var existing: Set<UNNotificationCategory> = []
        center.getNotificationCategories { found in
            existing = found
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 5)
        let ours = existing
            .filter { $0.identifier.hasPrefix(kCategoryPrefix) }
            .sorted { $0.identifier < $1.identifier }
            .suffix(kKeptCategories - 1)
        center.setNotificationCategories(Set(ours).union([category]))
    }

    let content = UNMutableNotificationContent()
    content.title = args.title
    content.body = args.body
    content.sound = .default
    if !args.actions.isEmpty {
        content.categoryIdentifier = categoryId
    }
    let request = UNNotificationRequest(identifier: id, content: content, trigger: nil)
    let sem = DispatchSemaphore(value: 0)
    var failure = ""
    center.add(request) { err in
        if let err = err { failure = err.localizedDescription }
        sem.signal()
    }
    if sem.wait(timeout: .now() + kPostTimeout) == .timedOut {
        jsonOut(["submitted": false, "id": id, "error": "timed out posting"])
        return 1
    }
    if !failure.isEmpty {
        jsonOut(["submitted": false, "id": id, "error": failure, "authorization": currentAuthorization()])
        return 1
    }
    jsonOut(["submitted": true, "id": id, "actions": args.actions.map { $0.0 }])
    return 0
}

/// Launched for a click: take the response, start the CLI, and stay until
/// it finishes so a long cleanup is not cut off.
func runRespond() -> Int32 {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let delegate = Delegate()
    UNUserNotificationCenter.current().delegate = delegate
    let deadline = Date().addingTimeInterval(kResponseTimeout)
    while !delegate.answered && Date() < deadline {
        RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.1))
    }
    if let proc = delegate.relayed {
        let relayDeadline = Date().addingTimeInterval(kRelayTimeout)
        while proc.isRunning && Date() < relayDeadline {
            RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.2))
        }
        if proc.isRunning {
            errorOut("relay still running after \(Int(kRelayTimeout))s; leaving it")
        }
    }
    return 0
}

let args = parseArgs(Array(CommandLine.arguments.dropFirst()))
let code: Int32
switch args.mode {
case "selftest": code = runSelftest()
case "authorize": code = runAuthorize()
case "post": code = runPost(args)
default: code = runRespond()
}
exit(code)
