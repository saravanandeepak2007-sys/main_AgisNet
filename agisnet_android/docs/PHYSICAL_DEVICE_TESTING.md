# AgisNet Physical Android Device Testing Guide

This guide covers the committed Android debug app (`1bfebd4`) on a physical Android phone. It is a manual test plan; unit tests, a successful build, and emulator results do not count as physical-device verification.

## Test-case ID note

The repository does not contain a separate S1–F4 manual test-case register. The IDs below are retained as requested and mapped to the established feature checklist: sharing, consent/permissions, SMS reception, migration, duplicate handling, encryption, history, notifications, lifecycle, and failures. If an external case register defines these IDs differently, reconcile the mapping before recording results.

## Safety and privacy rules

- Use only synthetic SMS and synthetic share/email content. Never use real OTPs, personal messages, account numbers, contact details, real suspicious URLs, or private email.
- Use a dedicated test phone/SIM and test accounts where possible. Do not run these cases on a device receiving real OTPs or private SMS.
- Use an owner-approved HTTPS test/staging backend and operator-issued test token. Enter the token only in AgisNet **Settings** on the phone. Do not put it in this document, a screenshot, a bug report, terminal output, or chat. Never enter the backend signing secret.
- Do not use `10.0.2.2` from a physical phone; it is the Android Emulator host alias. Do not point the app at an untrusted host or public development server.
- For category-specific notification cases, use deterministic, approved synthetic fixtures on a test backend. Do not infer a pass from an unpredictable live classification. If no approved test backend/fixture is available, mark the case **Not Run**.
- Do not inspect, export, copy, or upload the app's private database or Keystore. Do not clear app data, uninstall, delete Keystore aliases, root the phone, replay protected SMS broadcasts, or use real message content to force a key failure.
- Capture only evidence containing synthetic data. Hide the token field and Android notification shade/lock-screen previews before taking screenshots. Never attach raw logs that may contain message content, authorization headers, or credentials.

## Preparation

### Build and install the debug app

1. In Android Studio, open `D:\MAIN_AGISNET\agisnet_android`.
2. Select the **debug** build variant. Build the `app` configuration using **Run > Run 'app'**; or build from PowerShell in the Android project directory:

   ```powershell
   .\gradlew.bat assembleDebug
   ```

3. The APK is `app\build\outputs\apk\debug\app-debug.apk`. Android Studio's Run action installs the selected debug build on the selected device.
4. To install the built APK from a terminal instead, connect and authorize the device, then run:

   ```powershell
   adb devices
   adb install -r app\build\outputs\apk\debug\app-debug.apk
   ```

   Do not use `adb install -r` to downgrade or replace an app with a different signing key. Do not clear app data as a troubleshooting shortcut.

### Connect and authorize a phone

1. On the phone, open **Settings > About phone** and tap **Build number** seven times (wording varies by manufacturer).
2. Open **Settings > System > Developer options** (location varies), enable **USB debugging**, and connect the phone with a data-capable USB cable.
3. Unlock the phone and accept the USB debugging authorization prompt only for this trusted computer. Confirm the device appears in Android Studio's device selector.
4. Select the physical phone and run the debug app. Do not claim a case passed until it ran on this physical device.

### Configure the test environment

1. On the AgisNet home screen, open **Settings**.
2. Enter the base URL of the owner-approved HTTPS test backend and an operator-issued test install token; tap **Save settings**. Use only a trusted AgisNet host. Do not record the token. If no approved endpoint or token is available, skip backend-dependent cases and record **Not Run**.
3. On Android 13 and later, notification permission is separate from SMS permission. Record the Android version and permission state for each run.
4. For reception tests, use a second test phone/SIM to send synthetic SMS to the device under test. Example content: `AgisNet device test R1 - synthetic sample only`. Do not include an OTP or active URL.
5. Before each case, record the starting protection state and relevant permissions. Do not reset the app or erase history to make a case easier; use only the app's UI and disposable synthetic records.

### Recording convention

For **every** case, select one result and record a short evidence note:

- **Pass**: all listed expected results were observed.
- **Fail**: one or more expected results did not occur, or an unexpected privacy/security behavior occurred. Stop the affected test if real content might be exposed.
- **Not Run**: a prerequisite, approved test backend, disposable legacy fixture, or safe test harness was unavailable. State the blocker; do not count it as a pass.

Record case ID, date/time, phone model, Android version, app version/commit, backend environment label (not its token), permission state, and a synthetic-only observation. Never record the token or real SMS content.

## S — Share-to-AgisNet

### S1 — Share synthetic text from WhatsApp

- **Steps:** In a dedicated WhatsApp test chat, send a synthetic message to the phone. Long-press that message, choose **Share**, select **AgisNet**, and wait on the share screen.
- **Expected:** AgisNet opens and shows the shared text in its preview. No analysis starts until **Analyze** is tapped.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note whether the preview matches.
- **Precautions:** Use a test chat/account and synthetic text only; do not share a real conversation.

### S2 — Share synthetic text from Messages

- **Steps:** Receive a synthetic SMS from the second test phone. In the Messages app, select that message and use its **Share** action to choose **AgisNet**.
- **Expected:** The message text appears in AgisNet's preview; it is not submitted automatically.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note the preview and whether it stayed idle.
- **Precautions:** The SMS must be synthetic. Avoid sending test messages to a phone/SIM used for real OTPs.

### S3 — Share a synthetic Gmail message

- **Steps:** Send a short synthetic email between dedicated test accounts. Open only that email in Gmail; use Gmail's share action, or select its synthetic body text and invoke Android **Share**; choose **AgisNet**.
- **Expected:** The selected/shared email text is previewed and is not submitted automatically.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note whether Gmail exposed a share action and what content appeared.
- **Precautions:** Use test accounts and a test-only email. Never share real inbox content or email headers containing personal data.

### S4 — Share browser text/URL

- **Steps:** In a browser, enter the reserved test address `https://example.invalid/agisnet-device-test` (it is not a real service). Use the browser's **Share** action and select **AgisNet**.
- **Expected:** AgisNet previews the shared URL/text. The app does not open the URL itself.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note whether the URL appeared in preview.
- **Precautions:** Use only the reserved `.invalid` test domain; do not share or open a real suspicious URL.

### S5 — Verify preview content and source

- **Steps:** Share a synthetic test email/text containing a distinct subject and body, for example `Subject: S5 sample` and `Body: synthetic device test only`. Inspect the AgisNet preview and source label.
- **Expected:** The preview shows the supplied supported text and a source label; no unrelated content from the source app appears.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note whether subject/body/source were represented as expected.
- **Precautions:** Keep the sample generic and synthetic; do not include names, account IDs, or real addresses.

### S6 — URL is displayed but not opened

- **Steps:** Share the synthetic text `S6 sample https://example.invalid/check`. Wait without tapping the URL or **Analyze**.
- **Expected:** AgisNet labels/displays the detected URL in the preview and does not launch a browser or submit it.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note whether any external app opened.
- **Precautions:** Do not substitute a live URL. If the app opens any URL without action, stop and mark Fail.

### S7 — No automatic submission

- **Steps:** Turn on Airplane mode. Share synthetic text from any available source to AgisNet. Leave the preview open for 15 seconds without tapping **Analyze**.
- **Expected:** The preview remains idle: no analyzing indicator, result, network-failure message, or saved analysis is produced before confirmation.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note the state after 15 seconds.
- **Precautions:** Use synthetic text only. Restore connectivity after the case; do not use a real message to test submission behavior.

### S8 — Explicit Analyze, clear, and repeated tap

- **Steps:** Restore connectivity and share a new synthetic sample. Confirm the preview, tap **Analyze** once, and observe the progress/result or explicit failure. While it is running, tap **Analyze** again once. If the result succeeds, tap it once more after completion without changing content. On a separate preview, use **Clear** and verify it resets.
- **Expected:** Only the explicit action initiates analysis; rapid taps do not create concurrent requests, and a successful identical submission is not resubmitted. A failure remains an explicit no-verdict state; any retry must be a deliberate user action. Clear removes the preview state.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note submission/result count without recording request bodies.
- **Precautions:** Use a test backend and synthetic content. Do not expose backend logs, tokens, or request payloads in evidence.

## C — Consent and permissions

### C1 — Protection is off by default

- **Steps:** On a fresh disposable test installation, open **SMS protection** from the app. Before enabling it, inspect the switch, status, and Android **Settings > Apps > AgisNet > Permissions**.
- **Expected:** Automatic SMS Protection is off and AgisNet has not requested `RECEIVE_SMS` without user action.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note initial switch and permission state.
- **Precautions:** Do not uninstall or clear data on a device containing records you need to keep; use a disposable test install for first-install state.

### C2 — Consent explanation is shown

- **Steps:** In **SMS protection**, turn on **Automatic SMS Protection** without prior consent.
- **Expected:** The consent dialog explains that new SMS content is stored locally and message text may be sent to the configured backend; it explains sender handling and that AgisNet does not block/delete/forward/reply.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note whether the dialog is complete and readable.
- **Precautions:** Do not accept consent on another person's device or on a device where SMS monitoring is not authorized.

### C3 — Cancel consent

- **Steps:** From the consent dialog, tap **Cancel**; repeat once by dismissing the dialog with the system Back action.
- **Expected:** Protection remains off, no SMS permission prompt appears, and the user can choose again later.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note switch and permission prompt behavior.
- **Precautions:** No SMS content is needed for this test.

### C4 — Accept consent, deny SMS permission

- **Steps:** Tap the protection switch, tap **I agree**, then tap **Deny** on Android's `Receive SMS` permission dialog.
- **Expected:** Protection does not become active; the screen indicates SMS permission is required and does not claim messages are being analyzed.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note status and switch state.
- **Precautions:** Deny only on the dedicated test device; do not change another app's SMS permissions.

### C5 — Grant SMS permission

- **Steps:** With consent accepted, tap **Grant SMS access** or re-enable protection and grant Android's `Receive SMS` permission. If the test backend/token are configured, observe the resulting status.
- **Expected:** Permission state updates. Protection becomes active only when required backend/token prerequisites are configured; on Android 13+, denied notification permission is shown as alerts limited/required, not silently reported as fully active.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note permission and displayed status.
- **Precautions:** Grant `RECEIVE_SMS` only for this authorized test. AgisNet should not ask for `READ_SMS`.

### C6 — Disable protection and handle revoked permission

- **Steps:** With protection enabled and SMS permission granted, open Android app permissions and revoke **Receive SMS**. Return to AgisNet and observe the refreshed status while the protection switch is still on. Then switch protection off, send a new synthetic SMS, and check that no automatic analysis starts.
- **Expected:** With permission revoked while enabled, the UI reports that permission is required and does not represent protection as active. After switching it off, no automatic SMS analysis is performed.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note whether any record/request appeared while off and the resumed status.
- **Precautions:** Use a synthetic SMS; restore permission/protection only if needed for later cases.

## R — SMS reception

### R1 — Foreground reception

- **Steps:** Configure the approved test backend, token, consent, SMS permission, and protection. Keep AgisNet visible. From the second test phone, send `R1 synthetic foreground test`.
- **Expected:** One local saved check appears and progresses to a result or an explicit failed/pending state. The sender remains local; failures are not shown as safe.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note row count and terminal/pending state.
- **Precautions:** Use only the dedicated test SIM and synthetic text; do not screenshot the sender's real number.

### R2 — Background/locked reception

- **Steps:** Leave protection enabled. Press Home (do not force-stop the app), lock the device, and send `R2 synthetic background test` from the second test phone. Unlock after delivery and inspect **Saved checks**.
- **Expected:** The message is saved and WorkManager processes it when network constraints allow. If the backend is unavailable, the UI shows pending/failure rather than a low-risk verdict. If an alert appears, it contains no SMS body or sender.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note delivery, processing delay, and resulting state.
- **Precautions:** Lock-screen notification text must not contain the SMS body or sender. Use synthetic text only.

### R3 — Multipart SMS

- **Steps:** With protection enabled, send a 400-character ASCII synthetic message from the second phone. Put unique `R3-START` and `R3-END` markers at its beginning and end. Open the saved check after delivery.
- **Expected:** The assembled body begins/ends with the markers, segment order is preserved, and one logical message is recorded for the received multipart SMS.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — record marker/order/record count only, not the full body.
- **Precautions:** Message content must be artificial, with no OTP, real URL, or private data.

## M — Legacy-message migration

### M1 — Upgrade migrates a synthetic legacy record

- **Steps:** Run only on a disposable test phone if an approved earlier debug build with the legacy plaintext database format is available. Install that build, create one saved record containing synthetic text, then install the committed app over it with the same signing key **without uninstalling or clearing data**. Launch and wait for startup migration.
- **Expected:** The legacy synthetic record remains readable in **Saved checks** after the upgrade; migration does not silently discard it.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note prior build identifier, record count, and whether the synthetic record opens.
- **Precautions:** Do not seed or inspect the private database manually. If no approved legacy build/fixture is available, mark Not Run; never use real messages.

### M2 — Migration is repeatable without duplication

- **Steps:** After M1 passes, close and reopen AgisNet twice without clearing storage. Reopen the migrated synthetic record and compare the saved-check count.
- **Expected:** The record remains readable and the count does not increase due to repeated migration.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note count before/after each relaunch.
- **Precautions:** This case depends on M1's disposable legacy fixture. Do not delete the encryption key or alter database files.

## D — Duplicate handling

### D1 — Identical messages received at different times remain distinct

- **Steps:** Send the exact same synthetic text from the same test sender twice, at least one minute apart. Inspect **Saved checks** and compare received timestamps.
- **Expected:** Both legitimate deliveries are retained as separate records because they are separate received events; neither is silently lost.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note row count and distinguishable receive times.
- **Precautions:** Do not use an OTP or real message. Do not mistake identical text sent at different times for a duplicated broadcast.

### D2 — Duplicate delivery of the same event

- **Steps:** Run only if the project owner provides an approved device test harness that redelivers the same synthetic SMS event with the same sender, body, and timestamp. Deliver the event twice, then inspect history and the test backend's aggregate request count. Do not attempt to forge a protected SMS broadcast with shell commands.
- **Expected:** The same event is not stored/analyzed twice; there is one record and at most one effective work item.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note harness version and record/request counts, not content.
- **Precautions:** Without an approved harness, mark Not Run. Do not use `adb` broadcast injection or real SMS data.

## E — Encryption and Keystore behavior

### E1 — New synthetic SMS is saved and readable

- **Steps:** With protection enabled, receive one synthetic SMS. Open its saved check, leave the screen, then reopen it from **Saved checks**.
- **Expected:** The record can be read through the app and its sender is available only in the local UI. This checks app-level write/read operation, not independent proof of ciphertext.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note whether the app can reopen the record.
- **Precautions:** Do not inspect/export the database or use backups/root tools. Manual UI access cannot establish the at-rest ciphertext format.

### E2 — Existing encrypted history survives app restart

- **Steps:** Create a synthetic saved record, use Android's recent-apps screen to dismiss AgisNet (do not force-stop or clear data), reopen the app, and open the same record.
- **Expected:** Existing history remains readable with the same installation/Keystore; no record is replaced or lost.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note record count and read result.
- **Precautions:** Keep app data and signing identity intact. Do not uninstall or reset the phone during this check.

### E3 — Marker-prefixed input and safe Keystore failure

- **Steps:** Receive a synthetic SMS whose body starts `encv1:` followed by harmless test text; reopen the saved record. Do not induce a Keystore error on a personal test device. A forced error is runnable only with an owner-approved isolated fault-injection build and disposable device.
- **Expected:** The marker-prefixed text displays intact after storage/read. If an approved fault-injection run is used, new storage fails safely and existing encrypted history remains; no plaintext fallback or key replacement occurs.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — distinguish the normal round-trip from the optional fault-injection result.
- **Precautions:** Never delete/invalidate the Keystore alias, clear app data, or inspect ciphertext on a personal phone. Without a fault-injection build, mark the error-path portion Not Run; the unit test is the evidence for that injected failure.

## H — Saved history

### H1 — Saved-check list contains the test record

- **Steps:** Receive one new synthetic SMS with protection on. Open **Saved checks** from the AgisNet home screen.
- **Expected:** A row appears with the local source/sender, status, and synthetic message preview. Pending/failed results are not described as safe.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note row/status only.
- **Precautions:** Use synthetic content; do not include sender phone numbers in screenshots or shared reports.

### H2 — Open a saved-check detail

- **Steps:** In **Saved checks**, tap **Open** on the synthetic row. Review the detail, then return to the list.
- **Expected:** The corresponding local message and result/failure details open; sender information is not part of the backend request.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note correct record navigation.
- **Precautions:** Do not copy real SMS text from the detail screen.

### H3 — Delete synthetic history

- **Steps:** Delete one synthetic row using its **Delete** action and confirm it disappears. If the device contains only disposable test records, use **Clear all**, confirm the dialog, and reopen **Saved checks**.
- **Expected:** The selected synthetic row (or, after confirmation, all test rows) is removed and remains absent after reopening the screen.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note the deletion scope and resulting count.
- **Precautions:** Deletion is irreversible. Do not use **Clear all** if any non-test records are present.

## N — Notifications

Use an approved test backend with deterministic synthetic result fixtures. Do not use real scams or active malicious URLs to obtain a category.

### N1 — Normal result does not alert

- **Steps:** With notification permission granted, submit/receive a synthetic fixture configured by the test backend to return a completed Normal/low-risk result. Inspect the notification shade.
- **Expected:** No SMS risk alert is posted for a Normal result; the saved check remains available in the app.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note fixture label and whether an alert appeared.
- **Precautions:** If the backend cannot guarantee the category, mark Not Run. Do not use live harmful content.

### N2 — Suspicious alert is private

- **Steps:** Use an approved synthetic fixture that deterministically returns Suspicious. Wait for completion, then inspect the notification shade and lock-screen preview with the device locked.
- **Expected:** An alert is posted, but it contains no message text or sender. The public/lock-screen version gives only a generic prompt to open AgisNet.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note visible title/text only; do not capture content.
- **Precautions:** Use synthetic fixture text; keep the phone in a private test area and redact notification screenshots.

### N3 — Threat alert is private

- **Steps:** Use an approved synthetic fixture that deterministically returns Threat/high risk. Inspect the notification shade and the locked-device preview.
- **Expected:** A generic high-risk alert appears only after a completed result; no SMS body or sender is exposed on the notification/lock screen.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note whether content remained hidden.
- **Precautions:** Do not use actual threats, real phishing links, or private messages. Mark Not Run if no deterministic test fixture exists.

### N4 — Notification navigation and denied permission

- **Steps:** Tap a synthetic Suspicious/Threat notification and confirm AgisNet opens the matching saved detail. On Android 13+, deny **Show alerts** permission in Android app settings, repeat with another synthetic fixture, and inspect app status/history.
- **Expected:** Tapping the alert opens the correct local record. When notification permission is denied, the analysis may still complete and save, but no alert appears and AgisNet indicates alerts are unavailable/limited.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note destination record and permission state. Use Not Applicable for the permission-denial portion below Android 13.
- **Precautions:** Lock-screen and screenshots must reveal no message/sender; restore the chosen permission state after the case.

## L — App lifecycle

### L1 — Return from background

- **Steps:** With a synthetic share preview or saved-check list open, press Home, wait 30 seconds, then return to AgisNet using the app switcher.
- **Expected:** The app resumes without submitting a share automatically, losing a completed saved record, or showing a false safe verdict.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note screen/state before and after.
- **Precautions:** Use only synthetic content; do not use Android **Force stop** for this lifecycle check.

### L2 — App restart preserves history

- **Steps:** Create one synthetic saved check. Swipe AgisNet away from the recent-apps list, relaunch it from the launcher, and open **Saved checks**.
- **Expected:** The saved record remains available and readable after process recreation.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note record count and reopen result.
- **Precautions:** Do not uninstall, clear storage, or change the device/Keystore while validating persistence.

## F — Failure and recovery

### F1 — Offline reception

- **Steps:** With consent, SMS permission, and protection enabled, turn on Airplane mode. Send one synthetic SMS from the second phone, then inspect local history. Restore network connectivity and wait for WorkManager to continue.
- **Expected:** The message may remain pending while offline; it does not receive a fabricated low-risk verdict. After connectivity returns, it is processed or remains an explicit failure/pending state.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note pending-to-terminal transition and elapsed time.
- **Precautions:** Use synthetic text. Do not toggle protection off while evaluating queued work; restore connectivity after the case.

### F2 — Backend timeout

- **Steps:** Run only against an approved test backend configured to delay beyond the app's request timeout. Submit one synthetic share or SMS and observe status/history through the timeout and bounded retry period.
- **Expected:** No result is represented as Normal/safe when the request times out. The app records/reports failure or remains pending while an allowed retry is scheduled.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note test-backend fixture label and final state, not request payload.
- **Precautions:** Never create an intentional timeout against production. If no controlled test endpoint exists, mark Not Run.

### F3 — Authentication failure

- **Steps:** On an approved test backend only, temporarily configure a clearly invalid test token in **Settings** (never the signing secret or a real token). Submit one synthetic message, then restore the operator-issued test token.
- **Expected:** AgisNet shows an authentication/configuration failure and no verdict; it does not retry indefinitely or report the message as safe.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note the displayed error category only; do not record either token.
- **Precautions:** Use a non-production endpoint and dummy invalid value. Never paste credentials into chat, terminal history, screenshots, or the test report.

### F4 — Recovery after connectivity returns

- **Steps:** After F1 (or a controlled transient test-backend outage), restore network access and the valid test configuration. Wait for the queued work to run, then inspect **Saved checks**.
- **Expected:** The record receives a real completed result or an explicit failure; the app does not create duplicate history entries or map continued failure to Normal/safe.
- **Record:** `[ ] Pass  [ ] Fail  [ ] Not Run` — note whether the same record recovered and its final status.
- **Precautions:** Do not retry by repeatedly resending personal messages. Use one synthetic record and a test backend only.

## Completion

Before sharing results, confirm that all real messages, phone numbers, tokens, backend headers, and private URLs have been excluded. Report each case as Pass, Fail, Not Run, or Not Applicable; never convert an unrun/blocked case into a pass. Physical-device testing remains unverified until the cases have actually been run on the named device.
