"""
KubePosture Django settings.

All configuration via environment variables (django-environ).
See .env.example for available settings.
"""
from pathlib import Path

import environ
from django.core.exceptions import ImproperlyConfigured

env = environ.Env(
    DEBUG=(bool, False),
    ALLOWED_HOSTS=(list, []),
    CSRF_TRUSTED_ORIGINS=(list, []),
    LOG_LEVEL=(str, "INFO"),
)

BASE_DIR = Path(__file__).resolve().parent.parent

# Read .env file if it exists (local dev)
env_file = BASE_DIR / ".env"
if env_file.exists():
    environ.Env.read_env(str(env_file))

# ── Core ────────────────────────────────────────────────────────

SECRET_KEY = env("SECRET_KEY")
DEBUG = env("DEBUG")
ALLOWED_HOSTS = env("ALLOWED_HOSTS")
CSRF_TRUSTED_ORIGINS = env("CSRF_TRUSTED_ORIGINS")

# ── Apps ────────────────────────────────────────────────────────

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # Third-party
    "rest_framework",
    "django_filters",
    # Local
    "core",
]

# ── Component ───────────────────────────────────────────────────
# One image, one Deployment per audience, each serving only its own routes
# (docs/components.md): `web` the UI, read API, admin and login (people);
# `ingest` the importer API; `gate` the gate API (CI pipelines); `all` every
# route in one process (the default, and what a single Deployment runs).
KUBEPOSTURE_COMPONENT = env.str("KUBEPOSTURE_COMPONENT", default="all")
_URLCONFS = {
    "all": "kubeposture.urls",
    "web": "kubeposture.urls_web",
    "ingest": "kubeposture.urls_ingest",
    "gate": "kubeposture.urls_gate",
}
if KUBEPOSTURE_COMPONENT not in _URLCONFS:
    raise ImproperlyConfigured(
        f"KUBEPOSTURE_COMPONENT={KUBEPOSTURE_COMPONENT!r}: one of {sorted(_URLCONFS)}"
    )
_API_ONLY = KUBEPOSTURE_COMPONENT in ("ingest", "gate")

# Non-zero: /metrics is served on this port only, and that port serves nothing
# else but the probes (gunicorn binds it as a second listener).
METRICS_PORT = env.int("METRICS_PORT", default=0)

# Password login (the form at /accounts/login/ and /admin/login/):
#   on        always (no SSO in front)
#   loopback  only for requests from 127.0.0.1 with no X-Forwarded-For:
#             `kubectl port-forward` reaches it, a proxy or a Service does not
#   off       never; SSO (JWT_AUTH_ENABLED) is the only way in
PASSWORD_LOGIN = env.str("PASSWORD_LOGIN", default="on")
if PASSWORD_LOGIN not in ("on", "loopback", "off"):
    raise ImproperlyConfigured(f"PASSWORD_LOGIN={PASSWORD_LOGIN!r}: on, loopback or off")

# ── Middleware ───────────────────────────────────────────────────

MIDDLEWARE = [
    "core.middleware.component.MetricsPortMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "core.metrics.middleware.PrometheusMetricsMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "core.middleware.jwt_auth.ProxyJWTAuthMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
if _API_ONLY:
    # Bearer-token APIs only: no sessions, cookies, CSRF or user lookup.
    MIDDLEWARE = [
        "core.middleware.component.MetricsPortMiddleware",
        "django.middleware.security.SecurityMiddleware",
        "core.metrics.middleware.PrometheusMetricsMiddleware",
        "django.middleware.common.CommonMiddleware",
    ]
    # The admin app stays installed (models, migrations); it is not routed here.
    SILENCED_SYSTEM_CHECKS = ["admin.E408", "admin.E409", "admin.E410"]

ROOT_URLCONF = _URLCONFS[KUBEPOSTURE_COMPONENT]

# ── Templates ───────────────────────────────────────────────────

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "kubeposture.wsgi.application"

# ── Database ────────────────────────────────────────────────────

DATABASES = {
    "default": env.db("DATABASE_URL"),
}
# Persistent connections: without this every web request pays a fresh
# TCP + TLS (verify-full) + SCRAM handshake and a Postgres backend fork.
# One connection per gunicorn thread, so the total count is unchanged.
# Health checks re-validate a reused connection at the start of each
# request, so a Postgres restart / failover costs one reconnect instead
# of an error. Management commands (worker, crons) already hold one
# connection for their whole run and are unaffected.
DATABASES["default"]["CONN_MAX_AGE"] = env.int("DB_CONN_MAX_AGE", default=60)
DATABASES["default"]["CONN_HEALTH_CHECKS"] = env.bool("DB_CONN_HEALTH_CHECKS", default=True)

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# ── Auth ────────────────────────────────────────────────────────

LOGIN_URL = "/accounts/login/"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/accounts/login/"

AUTH_PASSWORD_VALIDATORS = [] if DEBUG else [
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
]

# ── Proxy-forwarded JWT auth (optional) ─────────────────────────
# Generic header-JWT auth for reverse-proxy front-ends that
# authenticate users upstream and forward a signed JWT (Pomerium,
# oauth2-proxy JWT mode, Cloudflare Access, Authelia jwt mode,
# Traefik forward-auth + OIDC).
# When enabled, the middleware auto-creates a Django User in the
# `viewer` group on first login. See docs/auth-jwt-proxy.md.

JWT_AUTH_ENABLED = env.bool("JWT_AUTH_ENABLED", default=False)
JWT_AUTH_HEADER = env("JWT_AUTH_HEADER", default="X-Pomerium-Jwt-Assertion")
JWT_AUTH_JWKS_URL = env("JWT_AUTH_JWKS_URL", default="")
JWT_AUTH_AUDIENCE = env("JWT_AUTH_AUDIENCE", default="")
JWT_AUTH_ISSUER = env("JWT_AUTH_ISSUER", default="")
JWT_AUTH_JWKS_CACHE_TTL = env.int("JWT_AUTH_JWKS_CACHE_TTL", default=3600)

# ── Static files ────────────────────────────────────────────────

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
STORAGES = {
    "staticfiles": {
        "BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage",
    },
}

# ── DRF ─────────────────────────────────────────────────────────

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework.authentication.SessionAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    "DEFAULT_FILTER_BACKENDS": [
        "django_filters.rest_framework.DjangoFilterBackend",
        # Makes the list views' `ordering_fields` / `ordering` live —
        # without it `?ordering=` was silently ignored.
        "rest_framework.filters.OrderingFilter",
    ],
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 25,
}

# ── KubePostureNG harness flag (Phase 5) ───────────────────────────

TESTING_HARNESS_ENABLED = env.bool("TESTING_HARNESS_ENABLED", default=False)

# ── Logging ─────────────────────────────────────────────────────

LOG_LEVEL = env("LOG_LEVEL")

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "verbose": {
            "format": "{asctime} {levelname} {name} {message}",
            "style": "{",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "verbose",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": LOG_LEVEL,
    },
    "loggers": {
        "django": {
            "handlers": ["console"],
            "level": LOG_LEVEL,
            "propagate": False,
        },
        "core": {
            "handlers": ["console"],
            "level": "DEBUG" if DEBUG else LOG_LEVEL,
            "propagate": False,
        },
    },
}

# ── Import bundles ─────────────────────────────────────────────
# See core/services/bundle_ingest.py. The upload view streams the body
# itself (DRF parsers are bypassed), so these caps — not Django's
# DATA_UPLOAD_MAX_MEMORY_SIZE — bound a bundle. Sized for a cycle of
# ~20 MB uncompressed today with generous headroom; all env-tunable.

IMPORT_BUNDLE_MAX_COMPRESSED_BYTES = env.int(
    "IMPORT_BUNDLE_MAX_COMPRESSED_BYTES", default=64 * 1024 * 1024,
)
IMPORT_BUNDLE_MAX_UNCOMPRESSED_BYTES = env.int(
    "IMPORT_BUNDLE_MAX_UNCOMPRESSED_BYTES", default=128 * 1024 * 1024,
)
IMPORT_BUNDLE_MAX_ITEMS = env.int("IMPORT_BUNDLE_MAX_ITEMS", default=50_000)
# The inventory envelope is one line (~1 MB today for a mid-size cluster).
IMPORT_BUNDLE_MAX_LINE_BYTES = env.int(
    "IMPORT_BUNDLE_MAX_LINE_BYTES", default=32 * 1024 * 1024,
)
# None → tempfile's default (TMPDIR / /tmp — an emptyDir in the chart).
IMPORT_BUNDLE_TMP_DIR = env("IMPORT_BUNDLE_TMP_DIR", default=None) or None

# commit logs `import.coverage_low` at ERROR when an importer-reported
# coverage ratio (matched / expected) is below this. The import still
# proceeds — partial scanner coverage is a valid snapshot.
IMPORT_COVERAGE_ALERT_RATIO = env.float("IMPORT_COVERAGE_ALERT_RATIO", default=0.9)

# Debugging aid only. The reap deletes a tuple's IngestQueue rows once it
# has recorded failed_count / last_error on the ImportMark; with this on,
# `failed` rows (and their raw payloads) are kept for the 14-day prune so
# a reproducible parse failure can be replayed. Turn on while
# investigating, off afterwards.
IMPORT_KEEP_FAILED_PAYLOADS = env.bool("IMPORT_KEEP_FAILED_PAYLOADS", default=False)

# Plain-JSON endpoints (commit, the testing harness) still go through
# Django's in-memory body limit; the default 2.5 MB is too small for
# harness scenarios that inline an inventory envelope.
DATA_UPLOAD_MAX_MEMORY_SIZE = env.int("DATA_UPLOAD_MAX_MEMORY_SIZE", default=16 * 1024 * 1024)

# Dates (a decision's expiry, "today") are UTC days, whatever the host's zone.
TIME_ZONE = "UTC"

# ── Inventory exposure ─────────────────────────────────────────

# Ingress class names to treat as non-public when computing
# Workload.publicly_exposed. Adds to the built-in "internal"/"private"
# substring heuristic in core/parsers/inventory.py:_is_internal_ingress.
# Comma-separated, case-insensitive. Example: "pomerium,nginx-internal".
INTERNAL_INGRESS_CLASSES = env.list("INTERNAL_INGRESS_CLASSES", default=[])

# ── Snapshots ──────────────────────────────────────────────────

# Sliding retention window for the Snapshot table. Per
# Architecture/dev_docs/03-data-model.md §Snapshot — Retention.
# `manage.py prune_snapshots` deletes rows older than this.
SNAPSHOT_RETENTION_DAYS = env.int("SNAPSHOT_RETENTION_DAYS", default=365)

# ── CVE decision support (core/cve, docs/cve-triage.md) ────────
# Image repositories built by us (prefix match on registry/repository): their fix path is a
# change in our own repository, not a newer upstream release.
CVE_OWN_IMAGE_PREFIXES = env.list("CVE_OWN_IMAGE_PREFIXES", default=[])
# `owner` written into exported exceptions.
CVE_EXCEPTION_OWNER = env.str("CVE_EXCEPTION_OWNER", default="security")
# The person running the MCP server: author of answers and decisions ("agent for <actor>" for drafts).
CVE_ACTOR = env.str("CVE_ACTOR", default="")
# Registry prefixes a mirror serves upstream repositories under, stripped to compare a running
# image with the upstream repository a pipeline scanned, e.g. "123.dkr.ecr.x.amazonaws.com/mirror/".
CVE_MIRROR_PREFIXES = env.list("CVE_MIRROR_PREFIXES", default=[])

# ── Gate and workload identity (docs/gate.md, docs/components.md) ─
# The gates configuration (YAML): target context, blocking bands, decision limits and
# approvers, SLAs, promotion soaks. Empty: the built-in defaults (core.gates.DEFAULTS).
GATES_CONFIG_FILE = env.str("GATES_CONFIG_FILE", default="")
# The largest evaluate request the gate reads (findings and package lists of a release's images).
GATE_MAX_BODY_BYTES = env.int("GATE_MAX_BODY_BYTES", default=64 * 1024 * 1024)
# The access configuration (core.access): who has which role. Empty: roles are not managed
# by configuration and a new SSO user becomes a viewer.
ACCESS_CONFIG_FILE = env.str("ACCESS_CONFIG_FILE", default="")
OIDC_JWKS_CACHE_TTL = env.int("OIDC_JWKS_CACHE_TTL", default=3600)
OIDC_HTTP_TIMEOUT = env.int("OIDC_HTTP_TIMEOUT", default=5)
# Tests and local issuers only.
OIDC_ALLOW_HTTP = env.bool("OIDC_ALLOW_HTTP", default=False)
# Public base URL of the web UI, for links in gate verdicts and reports.
KUBEPOSTURE_PUBLIC_URL = env.str("KUBEPOSTURE_PUBLIC_URL", default="")

# ── Supply-chain policy repository (docs/supply-chain-policy.md) ─
# The repository holding the release rule (core.policy_file), e.g. https://github.com/<org>/supply-chain-policy.
# Empty: no repository; the gate runs in learning mode and decisions made before 0.7.0 stay in force.
POLICY_REPO_URL = env.str("POLICY_REPO_URL", default="")
POLICY_REPO_REF = env.str("POLICY_REPO_REF", default="main")
# A mounted Secret: `token` (a fine-grained token), or `app-id`, `installation-id` and `private-key` (a GitHub App).
# Set: KubePosture pulls the repository and opens proposals itself. Empty: the repository pushes (push mode).
POLICY_REPO_CREDENTIALS_DIR = env.str("POLICY_REPO_CREDENTIALS_DIR", default="")
# GitHub's API; another for GitHub Enterprise Server (https://<host>/api/v3).
POLICY_REPO_API_URL = env.str("POLICY_REPO_API_URL", default="https://api.github.com")
POLICY_REPO_HTTP_TIMEOUT = env.int("POLICY_REPO_HTTP_TIMEOUT", default=20)
# Without credentials KubePosture reads nothing: the repository's workflow pushes each commit
# (POST /api/v1/gate/policy/snapshot/, an identity of scope policy). The largest push accepted.
POLICY_PUSH_MAX_BODY_BYTES = env.int("POLICY_PUSH_MAX_BODY_BYTES", default=16 * 1024 * 1024)

# ── Security (production) ───────────────────────────────────────

if not DEBUG:
    SECURE_SSL_REDIRECT = env.bool("SECURE_SSL_REDIRECT", default=False)
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_CONTENT_TYPE_NOSNIFF = True
    X_FRAME_OPTIONS = "DENY"
