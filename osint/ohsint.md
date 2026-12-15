# OhSINT - Image Metadata & Open-Source Intelligence (OSINT) Investigation Report

| Field | Detail |
| :--- | :--- |
| **Platform** | TryHackMe |
| **Room / Challenge** | OhSINT |
| **Category** | OSINT (Open-Source Intelligence) |
| **Difficulty** | Easy |
| **Tools** | `ExifTool`, Google Search, Twitter/X, WiGLE (`wigle.net`), GitHub, WordPress / Browser View Source |
| **Artifacts** | Provided image file (`WindowsXP.jpg` / task image) |
| **Date completed** | 2026-12-15 |
| **Status** | Completed |

## Objective
Extract embedded metadata from a provided image file and pivot across publicly available online platforms—including search engines, social media, wireless geolocation databases, GitHub, and a personal blog—to profile the target (`OWoodflint`) and recover sensitive credentials.

## Lab Environment
- **Platform:** TryHackMe OSINT challenge (no target VM deployment required; external internet OSINT tools used)
- **Files provided:** Single downloadable image file containing embedded EXIF metadata
- **Constraints:** Passive open-source intelligence gathering using publicly accessible web sources

## Background
Open-Source Intelligence (OSINT) involves collecting and correlating information from publicly available sources. Digital images frequently retain Exchangeable Image File Format (EXIF) metadata—such as camera details, GPS coordinates, and copyright strings—unless explicitly stripped before publication. A single username or copyright handle extracted via `ExifTool` can serve as a pivot point across social media, code repositories (GitHub), wireless network mapping databases (WiGLE), and personal websites where sensitive details or obfuscated credentials may be exposed.

## Investigation

### 1. Image Metadata Extraction (`ExifTool`)
- **Method:** Ran `exiftool '<FileName>'` against the downloaded challenge image to inspect embedded file metadata.
- **Evidence:**
  - EXIF metadata disclosed the image's copyright holder handle `OWoodflint` along with embedded location data.
- **Result:** Established the primary target username (`OWoodflint`) for cross-platform OSINT enumeration.

### 2. Search Engine & Social Media Pivoting (Twitter/X & WiGLE)
- **Method:** Queried Google for `"OWoodflint"`, inspected the resulting Twitter/X profile, extracted the posted wireless router BSSID, and queried `wigle.net` to geolocate the access point and resolve its SSID.
- **Evidence:**
  - Google search returned three primary profiles linked to `OWoodflint`: Twitter, GitHub, and a WordPress blog.
  - The Twitter profile avatar depicted a `Cat`.
  - A tweet disclosed the wireless access point BSSID `B4:5D:50:AA:86:41`.
  - Querying `B4:5D:50:AA:86:41` on `wigle.net` geolocated the access point to `London` and identified its wireless network SSID as `UnileverWIFI`.
- **Result:** Determined the target's avatar, city of residence (`London`), and connected wireless network SSID (`UnileverWIFI`).

### 3. Code Repository & Personal Blog Inspection (GitHub & WordPress)
- **Method:** Examined the target's GitHub profile/repositories and inspected the WordPress blog content and HTML source code.
- **Evidence:**
  - On `GitHub`, the target's personal email address was exposed as `OWoodflint@gmail.com`.
  - Posts on the WordPress blog revealed the target had gone on holiday to `New York`.
  - Inspecting the WordPress page source revealed an unusual string styled in white font color to blend into the background (`pennYDr0pper.!`).
- **Result:** Recovered the target's personal email address, travel destination, and obfuscated password.

## Findings

| # | Item | Location / Source | Result |
| :--- | :--- | :--- | :--- |
| 1 | Target handle / copyright owner | `exiftool '<FileName>'` | `OWoodflint` |
| 2 | User's avatar | Twitter profile (`OWoodflint`) | `Cat` |
| 3 | Target's city | `wigle.net` lookup for BSSID `B4:5D:50:AA:86:41` | `London` |
| 4 | Connected WAP SSID | Twitter tweet (`B4:5D:50:AA:86:41`) + `wigle.net` | `UnileverWIFI` |
| 5 | Personal email address | `GitHub` (`OWoodflint`) | `OWoodflint@gmail.com` |
| 6 | Holiday destination | WordPress blog (`OWoodflint`) | `New York` |
| 7 | Target's password | WordPress blog HTML source (white-colored text) | `pennYDr0pper.!` |

## Analysis
This investigation demonstrates how minor operational security oversights chain together into full account compromise. Leaving the `Copyright` tag (`OWoodflint`) intact inside the image's EXIF metadata allowed immediate correlation across Twitter, GitHub, and WordPress. Sharing a hardware BSSID (`B4:5D:50:AA:86:41`) publicly on Twitter enabled physical geolocation via crowd-sourced Wi-Fi wardriving databases (`wigle.net`), while committing an unmasked email address to GitHub and hiding a password via CSS/HTML white text on a WordPress blog exposed sensitive personal data through basic source inspection.

## Detection and Mitigation
- **Detection:**
  - Periodically audit public social media profiles, GitHub commit metadata, and personal blogs using OSINT reconnaissance tools to identify unintended leaks of email addresses, hardware MAC/BSSIDs, or location details.
- **Mitigation:**
  - **Strip EXIF Metadata:** Run `exiftool -all= <file>` on images before uploading them to public platforms to remove copyright names, device serials, and GPS coordinates.
  - **Avoid Posting Hardware Identifiers & Travel Details:** Never share router BSSIDs/MAC addresses or real-time travel plans on public social media accounts.
  - **Never Rely on Visual Obfuscation:** Do not store passwords or sensitive notes in web pages using matching foreground/background colors; use a dedicated password manager.

## Key Takeaways
- **Always inspect file metadata first:** `ExifTool` frequently surfaces usernames, author names, and GPS tags that serve as immediate OSINT pivot points.
- **BSSIDs act as physical location beacons:** Any wireless MAC address (`BSSID`) posted online can be resolved to an exact geographic location and network name (`SSID`) using `wigle.net`.
- **Check page source on personal blogs:** Hidden text styled with matching background colors is immediately visible when viewing raw HTML source code.

## References
- TryHackMe Room: *OhSINT*
- ExifTool by Phil Harvey (`https://exiftool.org/`)
- WiGLE Wireless Network Mapping (`https://wigle.net/`)
