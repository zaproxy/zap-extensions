# Changelog
All notable changes to this add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## Unreleased
### Changed
- Increase the default Client Spider adaptive wait timeout to 30 seconds.

### Fixed
- Count allowed resources even if out of scope in the Client Spider adaptive wait (Issue 9440).

## [0.37.0] - 2026-12-30
### Changed
- Expanded the recorder help with troubleshooting guidance.
- Updated Chrome and Firefox full extensions to v0.3.5.

## [0.36.0] - 2026-12-18
### Added
- Client passive scan rules are now shown in the Global Scan Policy Manager.

### Changed
- Depend on newer version of Common Library add-on.
- Added OWASP Top Ten, WSTG and policy alert tags to the client passive scan rules.
- Set the browser page load timeout, when using the adaptive wait strategy, to twice the adaptive timeout, so that pages which never finish loading no longer delay the spider.
- No longer write the unused `localzapurl` item to the browser local storage on launch.

### Fixed
- Clear the Client Map when the session changes in daemon/command line mode, it was only cleared when the GUI was shown.
- Wait for the browser to load the ZAP callback page when configuring the browser extension on launch, instead of failing if the page is not usable yet, for example in Firefox when the page load strategy is `none`.


## [0.35.0] - 2026-11-18
### Added
- Notify when browser is ready, once everything that runs on browser launch (e.g. authentication) has completed.
- Added method to get the user the scan is run as.

### Fixed
- Typos in help content.

## [0.34.0] - 2026-10-21
### Changed
- Updated Chrome and Firefox full extensions to v0.3.0.


## [0.33.0] - 2026-10-08
### Changed
- Maintenance changes.
- Updated Chrome and Firefox full extensions to v0.2.4.

### Fixed
- Ensure the Client Spider stops when the maximum duration is exceeded when no new nodes/components are found (Related to Issue 9471).
- Fix concurrency issue on browser shutdown.

## [0.32.0] - 2026-10-02
### Added
- Stand in for the AJAX Spider's `spiderAjax` automation job and `ajaxSpider` API, using the Client Spider, when the AJAX Spider add-on is not installed.
- Add `runOnlyIfModern` option to the `spiderClient` automation job, to only run the Client Spider if a "Modern Web Application" alert has been raised.
- Details of diagnostics we need in order to fix client recording/replaying problems.

### Changed
- Updated Chrome and Firefox full extensions to v0.2.3.
- Update the Client Spider clear action title capitalization (Issue 2000).
- Depend on newer version of Selenium add-on.
- Adjust log level to reduce log pollution.

### Fixed
- Respect spider and global exclusions (Issue 9439).
- Execute Selenium scripts synchronously when the browser is launched (Issue 9472).
- Address exceptions while handling browser extension events and when running the spider.

## [0.31.0] - 2026-08-14
### Changed
- Maintenance changes.
- Include cause of invalid URL in error message of Client Spider job.
- Updated Chrome and Firefox recorders to v0.2.1.
- Check launched browsers can access the callback URL, and retry more often.
- Updated Chrome and Firefox full extensions to v0.2.2.

## [0.30.0] - 2026-07-06
### Changed
- Wait always after component navigation while crawling.
- Follow any navigation component while crawling.
- Crawl component state changes.
- Help to show that the Client Spider is now the recommended option for modern apps.

### Fixed
- Normalise behaviour of Delete context menu item.

## [0.29.0] - 2026-06-30
### Changed
- Use new functionality from the browser extension for crawling.
- Fill text areas while crawling.

### Fixed
- Spider should finish when existingOnly option used with an empty Client Map. 

## [0.28.0] - 2026-06-26
### Added
- Client Spider existingOnly option, e.g. for scan rules.
 
### Changed
- Reduce duplicated accesses while crawling.
- Use adaptive wait by default for page load and action waits while crawling.
- Default threads to 1/2 number of cores, max 8.
- Updated Chrome and Firefox extensions to v0.2.0.

### Fixed
- Prevent temporary GUI hang when stopping the Client Spider.

## [0.27.0] - 2026-06-12
### Added
- Client Spider Options panel.
- Support for ZAP modes in the Client Spider.
- Show Client Spider icon in the Sites tree.
- More option API endpoints.

### Changed
- Change the Client Spider to crawl through page components (e.g. links) to reduce full page reloads, improving support for SPAs.

### Fixed
- Change the Client Spider to track all redirects while crawling.

## [0.26.0] - 2026-05-27
### Added
- More programmatic control of the spider.

## [0.25.0] - 2026-05-22
### Changed
- Updated Chrome and Firefox extensions to v0.1.9.
- Maintenance changes.

### Fixed
- Prevent interferences between the spiders and manual actions.
- Prevent loops when acting on elements due appended input data.

## [0.24.0] - 2026-05-07
### Added
- Client spider option "Action Wait Time".

### Changed
- Client map export to report the number of items exported.

## Fixed
- Client map export to export contexts defined with paths, e.g. like https://example.com/test/

## [0.23.0] - 2026-05-06
### Changed
- Client spider to wait for all browsers to close before reporting it has finished.

## [0.22.0] - 2026-04-14
### Added
- Persist Client History entries in the session.
- Add a button in the Client History tab to clear the history from both the GUI and session.
- Support exporting the Client Map via the Automation Framework export job (requires the Import/Export add-on).

### Changed
- Allow callback implementors to handle browsers closing.
- Depend on Database add-on.

## [0.21.0] - 2026-03-31
### Added
- Support for other add-ons to piggyback the secure connection established with the ZAP browser extension.
- Allow to avoid logout elements with the spider.

### Changed
- Set the extension order so that it will always be available to unordered extensions.
- Maintenance changes.

## [0.20.0] - 2025-12-15
### Changed
- Update the automation framework template to include missing field (`scopeCheck`).
- Update minimum ZAP version to 2.17.0.
- Updated Chrome and Firefox extensions to v0.1.8.

## [0.19.0] - 2025-12-03
### Changed
- Updated Chrome and Firefox extensions to v0.1.7.
- Bundle Chrome extension unpacked due changes in Chrome.

## [0.18.0] - 2025-11-04
### Added
- Add optional parameters for the Client Spider API action `scan`:
  - `numberOfBrowsers` - control concurrency (number of browser windows).
  - `scopeCheck` - select Scope Check (Flexible or Strict).
- Spider stats.

## [0.17.0] - 2025-09-02
### Added
- Edge recorder link to help.
- Support for stopping the spiderCient automation job.
- Support for configuring the client passive scan rules via the passiveScan-config Automation Framework job. This add-on now depends on the pscan add-on.

### Changed
- Updated Chrome and Firefox extensions to v0.1.6.
- Reduce warnings when passive scanning.

### Fixed
- Error logs to always include stack trace.
- Log Firefox missing at debug instead of error.

## [0.16.0] - 2025-06-20
### Added
- Client Spider scope check.
- Added optional parameters for Page Load Time and Max Crawl Depth to the Client Spider API.
- Recording advice and guidance.

### Changed
- Updated Chrome and Firefox extensions to v0.1.3.

### Fixed
- Client Spider to allow all requests while authenticating.
- Ensure that the `clientSpider` API endpoint `status` returns 100(%) only when finished.

## [0.15.0] - 2025-03-25
### Added
- Add API endpoints for the Client Spider.

## [0.14.0] - 2025-03-04
### Added
- Added an API action to export the Client Map.

### Fixed
- Correct Client Passive Scan Queue counter, which could be showing one when none left.
- Correctly fill input elements when spidering (Issue 8851).

## [0.13.0] - 2025-02-04
### Added
- Added support for Client Script Authentication when installed in conjunction with the Authentication Helper add-on.

## [0.12.0] - 2025-01-24
### Fixed
- Extension not enabled when launched from ZAP.
- Browser recording not enabled when launched from ZAP recorder.

## [0.11.0] - 2025-01-17
### Fixed
- Fix concurrency issue with page components which could lead to exceptions in the GUI.

### Changed
- Updated Chrome and Firefox extensions to v0.0.11.

### Added
- A context menu allowing users to Export Client Map.

## [0.10.0] - 2025-01-10
### Changed
- Update minimum ZAP version to 2.16.0.
- Maintenance changes.
- The current passive scan rules now uses a more specific CWE (Issue 8712).
- Updated Chrome and Firefox extensions to v0.0.10.

### Added
- Added support for Browser Based Authentication when installed in conjunction with the Auth Helper add-on.
- Client spider, along with Automation Framework support.

## [0.9.0] - 2024-11-29
### Changed
- Update minimum ZAP version to 2.15.0.
- Updated Chrome and Firefox extensions to v0.0.9.

### Added
- Support for menu weights (Issue 8369).

### Fixed
- Address exception with deleted messages while handling client event.

## [0.8.0] - 2024-01-16
### Changed
- Updated the Chrome extension to v0.0.8.

## [0.7.0] - 2023-12-01
### Added
- Support for base64 decoding in existing scan rules.
- Passive scan rule: JWT in Browser Storage.
- Additional input field data returned from the extension.

### Changed
- Updated the Firefox extension to v0.0.8.

## [0.6.0] - 2023-11-23
### Added
- Support for passive scanning.
- Passive scan rules:
  - Information Disclosure - Information in Browser Storage.
  - Information Disclosure - Sensitive Information in Browser Storage.

### Changed
- Dropped "to Clipboard" from ZAP copy menu items (Issue 8179).
- Changed to add back '#' nodes.

## [0.5.0] - 2023-11-07
### Added
- Client History and Details context menu items.

### Changed
- Maintenance changes.

### Fixed
- Do not use white background in Client Details and show Client Map icons properly when using Mac OS X look and feel (Issue 8175).

## [0.4.0] - 2023-10-31
### Added
- Note about custom containers in the help.
- Client Map context menu items.

### Changed
- Updated the Chrome extension to v0.0.7.

### Fixed
- Cases where the Firefox profile was not added successfully via Selenium.
- Reworked the Client Map to correctly handle parameters and more edge cases.

## [0.3.0] - 2023-10-23
### Changed
- Update minimum ZAP version to 2.14.0.
- Updated the Firefox extension to v0.0.7.

### Added
- AJAX spider enhancement.
- More help pages.

### Fixed
- Do not show ZAP API calls.
- Missing 'Cookies' translation.

## [0.2.0] - 2023-09-26

### Changed
- Updated the Chrome extension to v0.0.6.
- Disable client events automatically only for Zest recording.
- Create Firefox profile to enable the ZAP extension for all sites.

## [0.1.0] - 2023-09-19

### Changed
- Updated the Firefox extension to v0.0.6.
- Updated the Chrome extension to v0.0.5.

## [0.0.1] - 2023-09-11

- First version.

[0.37.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.37.0
[0.36.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.36.0
[0.35.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.35.0
[0.34.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.34.0
[0.33.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.33.0
[0.32.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.32.0
[0.31.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.31.0
[0.30.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.30.0
[0.29.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.29.0
[0.28.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.28.0
[0.27.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.27.0
[0.26.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.26.0
[0.25.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.25.0
[0.24.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.24.0
[0.23.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.23.0
[0.22.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.22.0
[0.21.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.21.0
[0.20.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.20.0
[0.19.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.19.0
[0.18.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.18.0
[0.17.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.17.0
[0.16.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.16.0
[0.15.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.15.0
[0.14.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.14.0
[0.13.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.13.0
[0.12.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.12.0
[0.11.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.11.0
[0.10.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.10.0
[0.9.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.9.0
[0.8.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.8.0
[0.7.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.7.0
[0.6.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.6.0
[0.5.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.5.0
[0.4.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.4.0
[0.3.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.3.0
[0.2.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.2.0
[0.1.0]: https://github.com/zaproxy/zap-extensions/releases/client-v0.1.0
[0.0.1]: https://github.com/zaproxy/zap-extensions/releases/client-v0.0.1
