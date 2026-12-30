"""Which apps the model learns, and which it must recognise as unknown.

All 40 appear in every sampled week. The unknown set mixes easy cases with near neighbours of known
apps (Webex against Zoom, Vimeo against YouTube), so the test is not flattering.
"""

KNOWN = sorted(
    [
        "youtube",
        "netflix",
        "twitch",
        "facebook-media",
        "spotify",
        "apple-itunes",
        "soundcloud",
        "snapchat",
        "tiktok",
        "instagram",
        "twitter",
        "facebook-web",
        "teams",
        "skype",
        "zoom",
        "whatsapp",
        "facebook-messenger",
        "slack",
        "outlook",
        "google-drive",
        "dropbox",
        "microsoft-onedrive",
        "github",
        "steam",
        "xbox-live",
        "riot-games",
        "office365",
        "google-www",
        "google-play",
        "microsoft-update",
    ]
)

UNKNOWN = sorted(
    [
        "webex",
        "seznam-email",
        "vimeo",
        "bing",
        "ea-games",
        "unity-games",
        "grammarly",
        "salesforce",
        "tinder",
        "apple-icloud",
    ]
)
