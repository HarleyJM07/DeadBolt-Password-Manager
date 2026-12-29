# Chrome Web Store listing

What to enter in the [developer dashboard](https://chrome.google.com/webstore/devconsole). It must stay true to `docs/PRIVACY.md` and to what the extension does: the store removes extensions whose answers don't match.

## Store listing

- **Name and summary:** come from `extension/manifest.json`.
- **Category:** the closest to tools or productivity. **Language:** English.
- **Icon:** `extension/icons/icon-128.png`. **Screenshots:** `1-choose.png`, `2-allow.png`, `3-filled.png` in this folder.
- **Homepage:** `https://github.com/HarleyJM07/DeadBolt-Password-Manager`. **Support:** the same with `/issues`.

**Description:**

> Fills your logins from DeadBolt, the offline password manager on your own computer.
>
> This extension needs the DeadBolt app (version 0.5.0 or later) for Windows or Linux, which is free and open source: https://github.com/HarleyJM07/DeadBolt-Password-Manager
>
> How it works
> • Click the extension's button on a login page, or press Ctrl+Shift+L.
> • Choose one of your logins for that site.
> • The first time a login is used after DeadBolt starts, DeadBolt asks you to allow it. The extension then fills it in. You press "Sign in" yourself.
>
> Made to do little
> • It only gets access to a page when you click its button there. It doesn't run in the background on the sites you visit.
> • It only offers logins saved for exactly the site you are on, so a lookalike address gets nothing.
> • It talks to DeadBolt on your computer, not to a server. No account, no analytics, no ads.
> • Your master password is only ever typed in DeadBolt.
>
> To set it up
> 1. Install and open DeadBolt.
> 2. In its settings, turn on "Fill logins in Chrome and Chromium".
> 3. Click the extension's button and choose "Connect".
>
> It doesn't save new logins from the browser yet, and doesn't fill login forms inside embedded frames.

## Privacy

- **Single purpose:** Fill a login from the DeadBolt password manager on this computer into the page the user is looking at, when the user asks for it.
- **Permissions:**

| Permission | Justification |
|---|---|
| `activeTab` | To see which site the current tab shows and fill its login form, only after the user clicks the extension's button or presses its shortcut there. |
| `scripting` | To find the username and password fields in that tab and fill in the login the user chose. The script is part of the package. |
| `nativeMessaging` | To ask the DeadBolt app on the same computer for the logins of that site. The extension has no server and can't work without the app. |
| `storage` | To keep the random token that identifies this browser to DeadBolt, so that the user has to connect it only once. No logins are stored. |

- **Remote code:** No.
- **Data usage:** tick **Authentication information** (it fills usernames and passwords), **Personally identifiable information** (usernames are often email addresses) and **Web history** (it reads the address of the site the user clicked on). Data that never leaves the computer counts too. Then tick the three certifications: all are true.
- **Privacy policy:** `https://github.com/HarleyJM07/DeadBolt-Password-Manager/blob/main/docs/PRIVACY.md`

## Test instructions for the reviewer

> The extension works together with the DeadBolt desktop app (free, no account). Install it from https://github.com/HarleyJM07/DeadBolt-Password-Manager/releases/latest and create a vault with any master password. In Settings, turn on "Fill logins in Chrome and Chromium". Add a login whose website is the address of any login page. Open that page, click the extension's button, choose Connect, and allow it in DeadBolt. Then choose the login and allow it.

## Publishing the first time

1. Register as a developer (one-time fee) with an account that has 2-step verification. Its email address can't be changed later.
2. Make the zip: `npm run extension:build && python3 .github/scripts/release.py extension-zip .`
3. **Add new item**, upload the zip, and **don't submit it**. This reserves the extension's ID.
4. **Package → View public key.** The key and the item's ID are both public. The ID goes into `EXTENSION` in `src-tauri/src/helper.rs`. Until then, release builds of DeadBolt don't show the setting.
5. Release DeadBolt 0.5.0.
6. Upload the `chrome-extension.zip` from that release, after comparing it with `SHA256SUMS.txt`. Fill in the answers above and submit. With "publish automatically" off, there are 30 days to publish after the review.

Later versions need only step 6. An extension may stay behind the app, but its version must be higher than the last one uploaded.
