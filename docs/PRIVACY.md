# Privacy policy

This policy covers DeadBolt, the password manager for Windows and Linux, and its browser extension. Last changed on 29 December 2026.

**In short:** your data stays on your computer. DeadBolt has no account, no server, no analytics and no advertising. The developer receives nothing from the app or the extension.

## The browser extension

The extension fills a login from DeadBolt into the page you are looking at, when you ask for it. It has no other purpose, and it makes no network connections of its own.

**What it handles**

| Data | When | What happens to it |
|---|---|---|
| The address of the site you are on (such as `https://example.com`, without the rest of the address), and whether the page has fields for a username and a password | When you click the extension's button or use its shortcut on that page | The extension passes it to DeadBolt on the same computer, to find the logins for that site. Neither keeps it. |
| Titles and usernames of your logins for that site | After that click | DeadBolt passes them to the extension, which shows them. They are not stored. |
| The username and password of the login you choose | After you choose it, and the first time after DeadBolt starts, after you allow it in DeadBolt | They are filled into that page and not stored by the extension. |
| A random token that identifies the connected browser | When you connect the browser | The extension keeps it in the browser's storage until you remove the extension or DeadBolt no longer accepts it. DeadBolt keeps a fingerprint (hash) of it with the browser's name and the date, until you disconnect the browser. |

The extension doesn't read pages in the background, doesn't record the sites you visit, never sees your master password, and never submits a form. It talks to DeadBolt through a small program that is installed with DeadBolt on your computer, not over the internet.

Once a login is filled in, the website can read it, as if you had typed it yourself. What the website does with it is up to that website's own privacy policy.

**Limited Use.** The use of information received from Google APIs will adhere to the [Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/user-data-faq), including the Limited Use requirements. The data above is used only to fill the logins you ask for. It is not sold, not given to anyone else, not used for advertising or to judge creditworthiness, and the developer never receives it.

## The app

- **Your vault** is one encrypted file on your computer. DeadBolt doesn't upload it. If you put it in a folder that another service synchronizes, that service gets the encrypted file.
- **Checking for updates** is the only time DeadBolt goes online. If you leave this on, DeadBolt asks GitHub at most once a day, when it starts, whether there is a new version, and downloads it from there when you choose to update. As with any download, GitHub sees your IP address; [GitHub's privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement) applies. Nothing about you or your vault is sent. You can turn it off in Settings.
- **Settings**, and the files that DeadBolt needs for quick unlock and connected browsers, are stored on your computer only.

## Removing your data

Remove the extension from your browser to delete what it stored. Disconnect browsers in DeadBolt under Settings → Browser extension. Your vault stays where you saved it until you delete the file and its `backups` folder.

## Changes and questions

Changes to this policy are published on this page, and its [history](https://github.com/HarleyJM07/DeadBolt-Password-Manager/commits/main/docs/PRIVACY.md) shows what changed. For questions, open an [issue](https://github.com/HarleyJM07/DeadBolt-Password-Manager/issues). Please report security problems privately instead, as described in the [README](../README.md#security).
