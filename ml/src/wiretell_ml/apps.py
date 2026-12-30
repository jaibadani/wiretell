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

# The lists above belong to the experiments in docs/02, 03, 06 and 07, and stay as they were so those
# results can be repeated. The model that ships knows the apps below.
NEW = [
    "amazon-prime", "apple-icloud", "bing", "booking-com", "chatgpt", "discord", "duckduckgo",
    "ea-games", "gmail", "google-hangouts", "google-maps", "google-translate", "grammarly",
    "linkedin", "pinterest", "reddit", "tinder", "vimeo", "webex",
]  # fmt: skip
# Not apps, but most pages open connections to them. Naming them keeps them from being mistaken for
# an app.
SERVICES = [
    "doh", "facebook-graph", "google-ads", "google-authentication", "google-fonts",
    "google-services",
]  # fmt: skip
SHIPPED = sorted([*KNOWN, *NEW, *SERVICES])

# Everything else is taught as one class, so that the model learns to say "none of these".
OTHER = "other"

# Never shown in training, not even as "other". They test whether that lesson carries over.
HELD_OUT = sorted(
    [
        "accuweather", "adobe-cloud", "apple-weather", "king-games", "moodle", "owncloud",
        "salesforce", "seznam-email", "unity-games", "zotero",
    ]
)  # fmt: skip
