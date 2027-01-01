# Changelog

Every release of the HyperDrop server, newest first, with the notes it was published with. The
[releases](https://github.com/hyperdrophq/hyperdrop-server/releases) hold the builds. Server Management
has [its own release notes](https://gethyperdrop.com/downloads/server-management/).

## 1.20.0 (2027-01-01)

- Updates are now signed twice: with the signature used so far, and with ML-DSA, a newer kind made to hold against quantum computers. The server checks the second signature on every update that carries one and refuses the update if it is wrong.
- Nothing to do on your side. Updates without the second signature still install for now; a later version will require it.
- The server keeps working with apps back to version 1.11.

## 1.19.2 (2027-01-01)

- A server set up with a free hyperdrop.link name, for example in Docker, now writes the link that approves the name to its log.
- Until the name is approved, opening the server by its IP address shows a page that says what to do, instead of sending the browser to an address that does not work yet.
- Security: a server set up with a free name it does not hold, because the name was taken, released or moved, no longer sends people who open a link at its IP address on to that name. Whoever held the name could have seen the link's path, not your files or passwords. Servers with a connected name or a domain of their own were never exposed. Details: https://gethyperdrop.com/docs/security/2027-01-01-server-free-name/
- A server stopped in the middle of changing its free name keeps the working name when it starts again.

## 1.19.1 (2027-01-01)

- HyperDrop now also comes as an official Docker image, ghcr.io/hyperdrophq/hyperdrop-server, for Intel and ARM computers. The guide and a ready compose file are in the public repository.
- The reminder about a new version also says what to do when your server runs in Docker: pull the new image.
- AI apps: editing a Windows text file keeps its line endings. A search says how many matches each file holds and how many there are in all, and searches started together wait their turn instead of being refused. Finding a file works with its words in any order.
- If your AI app doesn't show a tool, refresh the tools list in its HyperDrop connector settings.

## 1.19.0 (2026-12-31)

- Saving a note or replacing a file no longer overwrites a change someone made meanwhile. If the file changed after you opened it, HyperDrop tells you and keeps both your text and theirs until you decide. This works in every app and in the command line once they are updated too.
- An AI app that replaces a whole file, page or note must now say which version it read, or that you want whatever is there replaced.
- A second HyperDrop server started on a data folder that is already in use stops with a message instead of running beside the first one.
- The server keeps working with apps back to version 1.11.

## 1.18.1 (2026-12-30)

- When several AI apps or people change the same text file at once, an edit made by an AI app keeps what the others changed in other parts of the file, and is made again on the newest version instead of failing.
- An AI app that replaces a whole file, page or note can say which version it worked from. If someone changed the file since, the replacement is refused and nothing is lost.
- If the server stops while a file is being replaced, the file comes back whole: the earlier version or the new one, never a mix of the two.

## 1.18.0 (2026-12-30)

- AI apps connected to your server, such as Claude on a phone or the web, can look inside the files of a share, search them and read the parts they need. In shares you can edit they can also replace text inside a text file of up to 4 MiB.
- AI apps that are already connected can read and edit files this way without a new approval. To disconnect an app, sign it out in Signed-In Devices. With the audit log on, their reads and edits are recorded there.
- The server keeps working with apps back to version 1.11.

## 1.17.0 (2026-12-29)

- The link to a 3D model opens a viewer in the browser, with nothing to install: turn the model, zoom in and download the file. It shows STL, 3MF, OBJ, PLY, GLB, glTF and USDZ files up to 48 MB. In a share with several files, a model's name in the list opens the same viewer.
- Your account now remembers where you stopped in up to 2,000 videos and sounds, instead of 500. When the list is full, the oldest place goes first.

## 1.16.0 (2026-12-28)

- A video or a sound goes on from where you stopped on any of your devices: start it on your computer and finish it on your phone. A link opened in a browser signed in to HyperDrop does the same. The place is kept on your server with your account, and other accounts cannot see it.

## 1.15.1 (2026-12-27)

- The link to a single video or sound opens a page with the file's name, a player and Download, instead of the bare file.
- Someone who stops a video or a sound partway goes on from there when they open the link again in the same browser. The place stays in that browser and is never sent to your server.
- Films with chapters start sooner in Safari, most of all on an iPhone. For this, browsers no longer show a film's chapter menu. A downloaded copy keeps its chapters.
- In a gallery, the videos beside the one on screen load only once that one has enough to play.

## 1.15.0 (2026-12-26)

- The web client now comes with the server and works offline. By default it changes only with server releases, including on existing installations. Administrators can turn on independent signed web updates in Server settings.
- The web client previews pictures, video, audio, PDFs, text, Markdown, 3D models and web pages without downloading them.
- The page a new device opens from a sign-in code also guides a second phone.

## 1.14.1 (2026-12-24)

- Connected AI apps can tell you what a shared link opens and flag a missing start page. They get clearer guidance on when to share a file, gallery, folder listing or HTML site.
- HyperDrop now provides its icon to compatible AI apps.

## 1.14.0 (2026-12-24)

- Connected AI apps can edit shared notes and pages, manage recipients and change several shares at once. Review the recipients and links before confirming changes.
- Replace a file up to 4 MiB without changing its link. Text works in all connected AI apps. Binary files require a client that supports MCP Files uploads.
- Sign in to the web app through HyperDrop on the same device, or scan with another phone. Choose your account in the app and confirm it in the browser.

## 1.13.0 (2026-12-23)

- Slack can now notify HyperDrop when a member changes. Add the app's Signing Secret and subscribe to user_change in Slack. HyperDrop checks the member with Slack before signing them out and keeps scheduled checks for missed notifications.
- A confirmed departure signs the member out while keeping their account and shares. For immediate offboarding, choose Turn off sign-in in People.
- Slack invitations now open a page where you can launch HyperDrop on your device or sign in through the browser.
- Company login setup guides you through creating the app, checking credentials, matching accounts and reviewing access before activation.

## 1.12.0 (2026-12-22)

- Confirming a change asks less: with two-factor on, the authenticator code alone (or a recovery code); without it, the password alone. Signing in, changing a password and turning two-factor off still ask both.
- An app opens HyperDrop in the browser already signed in, after you choose Continue there. The link works once, for one minute.
- Signing out of HyperDrop in a browser also locks again every password-protected file link that browser had unlocked. Before, the next person at that browser who had such a link could open it without the password for up to a day (400 days if "This is my computer" was ticked); nobody else, and no other file, was exposed.
- A new server starts with automatic updates on, unless its install chooses off. A server installed already keeps its setting.
- On an account without two-factor, a phone or computer signed in less than a day ago can approve signing in another computer or a browser once you type the account's password.
- Finding people to share with answers faster for someone in many or large groups.

## 1.11.0 (2026-12-18)

- Accounts can carry a real name, set by an administrator, and people are found by it.
- Every app can share with people and manage groups; a share shows how many people it is shared with.
- A new server keeps an audit log from the start, unless its install chooses off. A server already installed keeps its setting, and an update does not change it.

## 1.10.7 (2026-12-16)

- On a server with many accounts, deleting an account and the list of every account answer faster. With 20,000 accounts, 400,000 files and 800,000 grants of a share to a person, deleting an account took about 150 milliseconds and now takes under one; with 100,000 accounts the whole list took 3.4 seconds and now takes one.
- The audit log answers a page filtered by date, by a share or by entries sent outside without reading every entry. With 2,000,000 entries a date filter took up to 0.7 seconds and now answers in under a millisecond.

## 1.10.6 (2026-12-15)

- After a power cut or any stop of the whole machine, a large server answers sooner: the check of its database before it answers reads the disk many pages at a time. With 10,000,000 shares that check took 1 hour 20 minutes and now takes about 13 minutes.

## 1.10.5 (2026-12-15)

- A server holding millions of shares answers within two seconds of starting, after an update or a restart. With 10,000,000 shares it took up to 47 seconds, and expired shares then waited over an hour for their first clean-up.
- On a large server, a page of your shares and a search by name answer faster, also while many accounts use the server at once, and an app's first copy of a large account arrives sooner. In an account of 2.7 million shares a search took about 0.7 seconds and now takes about a quarter of a second.
- The daily backup no longer holds up the removal of expired shares, and the check that every stored file is still on the disk runs more than twice as fast.

## 1.10.4 (2026-12-15)

- In a gallery's viewer, a mouse wheel turned sideways, or turned with Shift held, turns the page again, one page a notch (Chrome, Edge and Firefox).

## 1.10.3 (2026-12-14)

- In Safari, on a Mac and an iPhone, a gallery's viewer opens the first picture again. With server 1.10.2 it went on to the second one, so the first could not be seen.

## 1.10.2 (2026-12-14)

- In a gallery's viewer, a two-finger trackpad swipe turns the page only when your fingers lift. The picture follows them while they are on the trackpad, and taking the swipe back keeps the picture you were on.
- The next or previous picture comes into view from the first movement of a drag or swipe, also when it is narrower than the screen.

## 1.10.1 (2026-12-14)

- A gallery's viewer follows your hand, on a phone and on a computer. Drag or swipe sideways for the next or previous item, and drag up or down to close it back into its tile. On a phone, pinch or double-tap a photo to zoom, and tap to hide the buttons. A two-finger trackpad swipe turns the page.
- The gallery's slideshow button is removed.
- In a gallery, the outline of the selected tile is drawn whole, no longer cut off by the tiles beside it.

## 1.10.0 (2026-12-13)

- After a domain change the address the server left keeps working: links already sent under it open at the new address, and apps that were offline during the change follow the server when they next reach it. One old address forwards at a time, the one the server last left.
- An old free hyperdrop.link name stays connected to this server until you connect it to another server or release it in your HyperDrop account. An old domain of your own forwards for as long as its two DNS records point at this server, and shows as waiting when they do not.
- An admin sees the old address and can stop its forwarding: `hyperdrop domain forwards` lists it and `hyperdrop domain forwards end <domain>` ends it. Stopping a free name disconnects it from this server and leaves it in your account.
- Everyone signed in on a phone is told when the server's address changes, and the phone follows it.
- Apps of 1.10 or newer accept every newer 1.x server and leave the decision to it, and a server serves apps up to six versions older than itself, so an app still waiting in a store's review no longer holds a server update back.
- Company sign-in is by invitation.
- Besides Slack, a company login can be Keycloak, Authentik or another OpenID Connect provider. An admin tests the details by signing in with their own company account before they are used, so a mistyped secret never stops people signing in.
- People who sign in through Keycloak, Authentik or another OpenID Connect provider sign in again at least every 7 days in the browser and every 30 days in the apps, since the server cannot ask those providers who has left, unless the login is Authentik's and takes its people over SCIM.
- An Authentik login can take its people and groups over SCIM, so someone who leaves, deactivated or deleted in Authentik, is signed out at once.
- The apps and the command line sign in with a company login through your browser.
- Share with people: add colleagues or groups to a share and choose what each may do. They open it signed in, with no password, and find it under Shared with me.
- Who people can share with: an admin chooses whether each person can share with everyone on the server, with the people in their groups, or with no one; the app asks once, when a second person is added, and the answer starts as no one.
- An admin can pause sharing with people at once, and resume it with every share as it was.
- A share's owner or an admin can hand the share to someone else.
- An audit log records who signed in, who changed what, and who opened or downloaded each share and file, including visitors' IP addresses. It is off until an admin turns it on, and the web app lists and exports it.
- An account with many shares loads faster in the apps: the file lists of many shares arrive in one answer.
- On the command line, `sync matches` lists the files of chosen shares that match a search, a page at a time, and `sync show` reads one share, both from this device's copy of the share list. Every `sync list` row also carries `fileFacts`, what its files say of the share. A `sync list --files` search now answers each row's match count and leaves its files out (`files: []`, `filesOmitted: true`); `sync matches` lists them.
- On the command line, `sync list --filter <choice>` lists the shares of one kind or state (files, galleries, notes, websites, password, expiring, linksOff), `sync list --around <id>` answers the page that holds a share, every `sync list` without a search answers `filters`, each choice with its count, and `sync rows` reads up to 1,000 shares by id, all from this device's copy of the share list.
- Sharing a folder of many small files is several times faster.
- Replacing a share's files with a file of the same name as one it already holds keeps that file's link. Before, that file could take the link of another file the replace removed, so a link already sent could open the wrong file.
- A server behind a router can take a domain of your own from the apps: Change Domain shows the router's public address to put in the two DNS records.
- HyperDrop for the web, which this server installs and serves at /app: a new look in black, white and grey; company sign-in, groups that can follow a Slack user group, sharing with people, Shared with me and the audit log, set up and used from the browser; People loads 100 accounts at a time and searches the whole server; search asks the server and finds any of your shares; a new share holds up to 10,000 files; the Domain page shows the old address and whether it still forwards.
- The server and the command line are built with Go 1.27.5 in place of 1.27.4, and golang.org/x/net 0.65.0. Three of the flaws this fixes could be reached on the server, all only to slow it down: anyone could make it spend about two seconds of processor time on each HTTPS connection that named a very long host name, anyone holding a link to a password-protected share, or any file link, could make it hold about 30 MB of memory for a moment with a crafted password form, and any request carrying crafted JSON took a few times more memory to read. Nothing could be read or changed. In the command line only a dishonest server you had joined could reach the last one, at worst slowing an answer. Details: https://gethyperdrop.com/docs/security/2026-12-11-go-1-27-5/
- Claude on a phone or on the web, and any AI app that takes a remote MCP server, can connect to your server at https://your-domain/mcp: publish a note or a page, find, edit and delete your shares, and make Receive Inboxes. Copy the address in Settings, AI Agents (on a phone: Settings, Connect an AI app) and add it to the AI app as a connector; nothing is typed. An AI app cannot administer the server, and an admin can turn the feature off with `hyperdrop server ai-apps off`.
- If you go back to 1.8, AI apps stay listed with your devices but can no longer connect.
- If you go back to 1.8, first run `hyperdrop-server company-login sign-out-all`: 1.8 cannot check who is still in your company, so sign-ins made on 1.10 would keep working. On 1.8 only owners reach their shares, the old address stops forwarding and an old free name's DNS record is no longer kept current; nothing is lost, and 1.10 picks all of it up again.

## 1.8.7 (2026-12-06)

- A link's preview in Telegram and other chat apps shows the current HyperDrop icon. The preview picture's address now changes whenever the picture does, so a chat app no longer shows an older one it had stored. Previews already sent keep theirs.

## 1.8.6 (2026-12-06)

- The server's HTTPS certificates use an ECDSA P-384 key instead of P-256, the curve Chrome asks websites to move away from. A server switches at its next certificate renewal, within about a month.

## 1.8.5 (2026-11-25)

- A device signed in less than a day ago can add a phone and approve a browser or a computer when the account has two-factor authentication: its code is asked as before. Without two-factor, adding a phone asks for the account's password instead of refusing.
- On a Synology NAS, the daily check for a new server release can be turned off in the package's settings file.
- The libraries the server is built with are updated.

## 1.8.4 (2026-11-23)

- The server now uses SQLite 3.54.1 in place of 3.53.3. None of the flaws it fixes could be reached in HyperDrop: each needs database commands or a database file made by an attacker, and the server runs only its own commands on files it made itself. Details: https://gethyperdrop.com/docs/security/2026-11-23-sqlite-3-54-1/

## 1.8.3 (2026-11-19)

- The pages a server shows visitors (file listings, galleries, Receive Inboxes, the password form) now run only their own script, a second layer of protection against a harmful file or share name.

## 1.8.2 (2026-11-18)

- A file whose name is not valid Unicode text is refused at upload with a clear answer instead of a server error, and a damaged record of a partly uploaded file is no longer trusted.

## 1.8.1 (2026-11-17)

- Duplicate a share to get a new link you can edit on its own.
- Turn a share's links off to keep it to your own devices: visitors see that the link is temporarily disabled, and you can create a share with its links off until it is ready.
- The share list's filter is one menu: files, galleries, notes, websites, and shares with a password, an expiration or their links off, each with its count.
- Duplicating a share works on a server that runs in an unprivileged container.

## 1.7.10 (2026-11-13)

- Updated the networking and cryptography libraries the server and apps are built with. A damaged or crafted video can no longer stop the preview.

## 1.7.9 (2026-11-12)

- Sign-in passwords are stored with a stronger hash; existing passwords are upgraded at their next sign-in. A Live Share starts with more places for visitors, gives a free place to whoever holds the fewest, and counts visitors from one network together, so a few addresses can no longer fill a share. Files in a server folder whose names contain a backslash are no longer listed in linked shares. An account can create more shares in a short time before it is asked to wait.

## 1.7.8 (2026-11-12)

- When too many people open a Live Share at once, the extra visitors wait in line for a free place instead of being turned away, and a browser shows a page that retries by itself. The number of downloads a Live Share serves at once grows with the sharer's connection.

## 1.7.7 (2026-11-11)

- Changing an account's password, or an administrator resetting it, also ends the 12-hour block on its sign-in codes, so whoever replaces a stolen password can sign in again at once.

## 1.7.6 (2026-11-11)

- A file sent to a Receive Inbox is stored without invisible characters in its name, so a look-alike name can no longer pass for another file's.
- Built with Go 1.27.4, which fixes a way to crash the server over HTTP/1.

## 1.7.5 (2026-11-10)

- A share's link pasted in a chat is titled with the share's name, whichever of its links was pasted; the file's name follows in the description.

## 1.7.4 (2026-11-10)

- A share password you set from now on is at least 8 characters and not one of the most common; shares already protected keep theirs, and wrong guesses at a share's password slow down the longer they go on.
- Taking another administrator's access away asks for your password and code, like deleting one, and a wrong guess at an invite or a device link no longer locks your address out of signing in.
- A Receive Inbox makes room when strangers' uploads crawl on a busy server and pauses an address whose uploads keep failing; files declared but never uploaded are cleared after a week.
- The Linux installer forgets the administrator's password as soon as the server has it, the DSM 6 install scripts check the folder they write into, and a server set up without the update sandbox keeps its updates armed.

## 1.7.3 (2026-11-10)

- A video preview that converts slowly no longer says "Waiting for the server…" once the whole file has been read: it says the conversion is still running.
- A slow video conversion steps down only to sizes the video reaches, so a small clip is no longer re-converted at sizes it never had before it plays.
- On a Synology NAS running DSM 7, the Storage tab of HyperDrop's page in DSM reads the package's settings once per request instead of twice.

## 1.7.2 (2026-11-09)

- HyperDrop's page in DSM now shows why it refused something, such as a DSM user who is not an administrator or a signed-out session, instead of a generic error.
- On DSM 6 the HyperDrop page no longer does anything as root beyond checking its own program: it becomes the package user first and verifies your DSM session through DSM's own web API.
- When the server is busy, an upload says so while it retries instead of reporting a lost connection, and an account that reaches the number of files its quota allows is told that rather than that it ran out of storage.

## 1.7.1 (2026-11-09)

- On a Synology NAS running DSM 6.2, HyperDrop now has its page in DSM's main menu, like on DSM 7: see whether it runs, change the address, the ports and the proxy, open the log and reset an administrator's password. The Storage tab shows where the data lives.
- The server's health, and the Synology settings page, say when the server has no certificate for its address yet, and which router forwards would let Let's Encrypt issue one.
- The Synology install wizard says the first administrator is a HyperDrop account, not the DSM user, and that people reach the server at https:// plus the address, with no port.
- Under heavy load the server also lets go of a browser's HTTP/2 download that has stopped taking data, without dropping the other pages on its connection.
- A Linux server's service gets a memory cap at its next update, so a server that runs out of memory restarts instead of freezing the machine. A new install on a machine with no swap also adds a 512 MB swap file, which uninstalling removes.

## 1.7.0 (2026-11-07)

- A zip of a share's uploaded files can pick up where it stopped after a dropped connection, using the browser's Resume or a download tool.
- When a server is too busy for another zip, a visitor sees a page that says so, tries again every 30 seconds and starts the download when there is room. One address runs three zips at most, and a flood on one share leaves room for the others.
- A small server stays up and keeps answering through a flood of connections or requests, closing connections that send nothing or take nothing. Visitors can see a busy page until the flood ends.
- Creating an account, deleting one and giving one more server folders ask for your own password, and your authenticator code if you use one. Update your apps to 1.7 to do these from them.
- A browser your phone approved and a phone added by a device link now raise the same alert as any other new sign-in.
- New share links are longer and harder to guess. Links you already sent keep working.
- A quota also counts unfinished uploads, gallery tiles and video posters, and allows one file per 4 KiB of quota, at least 1,000. The server keeps 5% of its disk's file slots free.
- Past a share's limit on wrong passwords, each address keeps one try an hour, so nobody can lock visitors out by guessing.
- On a Synology, the package's setup scripts are harder to trick with planted links.

## 1.6.4 (2026-11-04)

- The pages your visitors see, and the Synology settings page, use HyperDrop's blue accent, with white text on it that stays easy to read.

## 1.6.3 (2026-11-04)

- Server Management can reset the password or two-factor of any account on a server it installed, not only an administrator's.

## 1.6.2 (2026-11-03)

- A free hyperdrop.link name connects within seconds of your approval: for ten minutes after you choose one, the server checks for your approval every ten seconds instead of every few minutes.

## 1.6.1 (2026-11-03)

- Changing your password also cancels any phone sign-in that was approved but not yet finished, even when you keep your other devices signed in.
- A video or song played from a shared web page or a gallery shows HyperDrop's mark sharp on the iPhone lock screen; a shared website that has its own icon shows that instead.
- On a Synology, Package Center shows HyperDrop's new icon.

## 1.6.0 (2026-11-02)

- HyperDrop apps and servers work together across two versions: an app on 1.6 works with servers 1.5 to 1.8, so a phone that has not updated yet keeps working when the server does. Apps and servers older than 1.6 keep the one-version rule, so a pair works when both sides accept it.
- Notifications follow where you are: when you are at one of your computers, only that computer tells you what happened on your account, and when you are away from every computer, your phones tell you at once. A computer signed in to your account and a change of the server's address still reach every device, always.
- Opening an inbox on one device takes its notifications down on your other devices.
- A phone reminds you to open HyperDrop only for an upload that opening the app can finish; when an update, a sign-in or a full server is in the way, the upload says so instead.
- Change Authenticator App… moves your account to a new authenticator app in one step, without ever turning two-factor off, and gives you new recovery codes.
- HyperDrop asks for your own password, and your authenticator code if you use one, before it resets another account's password or second factor.
- Signing a computer in with your phone starts on the computer: it shows a code, you scan it with Sign In Another Device… on the phone, type on the computer the server address the phone shows, then confirm on the phone as before. Against a server older than 1.6, a computer signs in with its password.
- A wrong password on a protected share says how many tries are left.
- The server's own pages (a share's password page, not found, joining and the browser app's unavailable page) take the apps' black-and-white look.

## 1.5.0 (2026-10-30)

- The server now holds an administrator to two-factor: until an administrator's account has a confirmed second factor, the server lets it set that up and nothing else.
- An administrator can require two-factor for every account. Anyone who signs in after it is turned on sets up two-factor first; devices already signed in keep working, and turning it off lifts the requirement at once.
- HyperDrop asks for your password, and your authenticator code if you use one, on every change of the server's address and every change of the browser app, automatic updates, computer sign-in or two-factor switch, and when resetting another account's password or two-factor.
- Signing a computer or a browser in with your phone asks you to confirm once after the scan, holds the button for 5 seconds (10 when the computer is not on the phone's network, with a red warning), and makes the phone unlock before it approves.
- On a server that installs updates on its own, the updater now runs in a systemd sandbox wherever a test proves it works on that machine, and otherwise keeps running as before. The server image runs as an unprivileged user: a volume an older image created needs one chown, which the server's refusal explains.
- Pages that list a very large share show 500 files at a time with a More link, and the server decodes at most eight compressed uploads at once, asking a client to retry when it is busy.
- Repeated wrong sign-in guesses are also counted per network, not only per address.

## 1.4.0 (2026-10-29)

- A direct link to one file now opens that file alone: whoever holds it can no longer reach the rest of the share. Stop Direct Link ends one file's link without touching the share.
- A direct link copied before this update still opens the whole share to whoever holds it. Copy the file's direct link again and send the new one.
- Publishing a folder again with `hyperdrop add --mirror` or an AI agent now updates the share all at once: visitors see the old version or the new one, never a mix, and the page stays up while the new files upload.
- HyperDrop asks for your password, and your authenticator code if you use one, before it moves your server to a new address, connects or disconnects a free name, or turns automatic updates, the browser app or signing in with a phone on or off.
- Every administrator is told on their phones and computers when the server's address changes, so a move nobody made can't go unnoticed.
- A server with its own domain, no free name and no Automatic DNS setup no longer asks HyperDrop's service for its address, or looks up its DNS, every few minutes: it checks only when you run the checks in Domain & Connectivity. A server installed behind a router still asks every 30 minutes whether its ports answer from outside, and an Automatic DNS setup of "No updates needed" keeps the checks every few minutes.

## 1.3.2 (2026-10-29)

- Guessing an account's or a share's password from many addresses at once is slowed down for that account or share, while a browser where you chose "This is my computer" keeps its own pace; a new password that is one of the most common ones is refused.
- Another website cannot make a visitor's browser use up their guesses at a share's password, and wrong guesses at one share pause only that share for the address, for an hour at first.
- With automatic updates off, a server updates its web client only when you update the server.
- An AI agent publishing a folder again sends only the files that changed, can remove what the folder no longer holds, and gets a short answer: add_files and share_files list every file only when asked.

## 1.3.1 (2026-10-28)

- Phones are not alerted about a computer that was signed out before the alert went out, and a computer's sign-in alert can no longer be misworded by quotation marks in its name.
- A visitor's stalled connection can't hold zip downloads or flood a live share's computer, and a stolen database no longer gives away recovery codes.

## 1.3.0 (2026-10-27)

- A computer can sign in with a phone: the HyperDrop app on a Mac, Windows or Linux computer shows a code, and a phone already signed in to that account approves it with a number match, after a warning and a five-second hold.
- Every other device of the account is told when a computer signs in this way, and signing out the phone that approved it signs that computer out too. Admin accounts can't sign in this way, and an admin can turn it off with hyperdrop server desktop-sign-in off.

## 1.2.1 (2026-10-27)

- Browsers are told to reach your server over https only, so a link opened or an address typed without https:// can't be quietly downgraded to an unencrypted connection.

## 1.2.0 (2026-10-26)

- HyperDrop in your browser: sign in at your server's address and share, download and manage everything from any computer, with phone sign-in for computers you don't trust.
- A Receive Inbox's size and file limits can be changed after it is made, in the browser, from the command line and by AI agents.
- From the command line and AI agents, a share's preview picture can be removed and a server folder can be taken out of a share.

## 1.1.1 (2026-10-24)

- A new server starts with automatic updates off unless you choose them while setting it up; servers already installed keep updating themselves. An administrator turns them on or off in HyperDrop or in Server Management.
- The server warns about disk space only when less than 100 MB is left for new shares.
- Linux: the installer of server updates refuses a staged file it cannot read safely, and the server binaries rebuild byte for byte from the source on GitHub, so you can check them.

## 1.1.0 (2026-10-23)

- Signing in a phone from a computer no longer asks for your HyperDrop password. An account with two-factor sign-in confirms with its authenticator code, beside the number the phone shows.
- The computer shows the IP address the phone signs in from, and has five minutes to approve it.
- The server keeps 1 GB of disk free for the system instead of 10% of the disk, and warns only when the room for new shares runs low.
- Synology: the update page says your settings are kept, so an update needs only Next.
- Up to 16 apps of one account follow its shares live, a server whose public IP changes stops renewing the old address's certificate, and the server log names scanners once a minute and counts abandoned connections.

## 1.0.2 (2026-10-22)

- A shared web page shows the share's own icon in the browser tab when the share holds a favicon.ico, favicon.svg or favicon.png, and a new or changed icon shows on the next visit.

## 1.0.1 (2026-10-22)

- Synology: the install wizard asks for one address, a free HyperDrop name or your own domain.
- Synology: installing the same or a newer package opens an upgrade wizard with the current settings, so ports, proxy and address change without uninstalling.
- Synology DSM 7: a HyperDrop page in DSM's main menu changes the settings with an automatic undo, guides moving the data to another volume and resets an administrator's password.
- Synology DSM 7: HyperDrop's data lives in a DSM shared folder you can back up.
- The server says when a proxy sends PROXY headers it does not trust, when stored files are missing, and when an address change is waiting.

## 1.0.0 (2026-10-21)

- Initial release.
