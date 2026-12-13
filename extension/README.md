# aikotoba for Chrome

A Chrome (Manifest V3) extension that fills and saves logins from aikotoba. It has no
build step and no dependencies: the folder is the extension.

## Install

1. Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked** and pick
   this `extension` folder. The extension id must read `pfejnincklckmdnippbcoeccbepgaifh`
   (the `key` in `manifest.json` fixes it; aikotoba only answers that id).
2. Register the native messaging host once, then restart Chrome:

   ```sh
   aiko browser install-host
   ```

3. Pair: click the aikotoba button in the toolbar, then **Pair this browser**. A 6-digit
   code appears. Approve it in the aikotoba app, or run `aiko browser approve 123456`.
   The popup shows **Paired** once you have.

## Use

- On a login page, click the key icon in the username, password or one-time-code field
  (or focus an empty field once after the page loads). Pick a login to fill it.
- On a signup or change-password form, the list offers **Suggest a strong password**. It
  fills the new password and its confirmation, following the site's password rules.
- After you sign in with a new or changed password, aikotoba asks whether to save it:
  **Save**, **Not now** or **Never for this site**.
- The toolbar popup shows the same status, lists the logins for the current tab with a
  **Fill** button, and has a password generator with a **Copy** button.
- If aikotoba is locked, unlock it with Touch ID from the list, the prompt or the popup,
  or in the aikotoba app (`aiko unlock`).

## Tests

```sh
cd extension && node --test test/
```

The tests cover form detection, the URL helpers, the native-messaging queue, sender and
message validation, the nonces, and the background worker's routing (run against a fake
`chrome` and a fake host). They also run `node --check` on every script.

## Security design

- **The page never sees vault data.** The login list and the save prompt are extension
  pages in iframes; page scripts can't read inside them. The key icon is an empty button
  in a closed shadow root. Only the values filled into the page's own fields, after you
  click a login (or press Enter on it), reach the page. Nothing is filled on page load.
- **The background decides the page.** Matches, fills and saves use the URL Chrome reports
  for the content script's frame (`sender.url`, `frameId`, `documentId`), or the active
  tab's URL from `chrome.tabs` for the popup, never a URL from a message. aikotoba itself
  refuses to fill a login that isn't for that site.
- **Frames prove where they belong.** When a content script opens the list, it registers
  a random one-time nonce; the background stores that frame's tab, frame id, document and
  URL. The iframe passes the nonce back; only a frame in the same tab can use it, only the
  first one that does, and it ends when the list closes, after a fill, or after 2 minutes.
  Fills go only to that frame and document, and only into visible, enabled fields.
- **Clickjacking.** Our iframes are styled with inline `!important` rules; if a page script
  changes them, they close. Inside, IntersectionObserver v2 must report the frame as
  visible and unobscured for a moment before a click counts.
- **No secrets at rest.** The pairing token and client id live in `chrome.storage.local`;
  passwords never do. A pending "save?" item lives in `chrome.storage.session` (memory
  only, not readable by content scripts) for 2 minutes. The password being saved is
  compared with the vault inside the background worker and never sent back to the page.
- **No remote code.** No `eval`, no `innerHTML` with page or vault data, a strict CSP for
  extension pages, and only the `nativeMessaging`, `storage` and `activeTab` permissions.
- Pages served over plain http can still be filled, but the list warns that the page
  isn't secure.
