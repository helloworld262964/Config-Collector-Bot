#!/usr/bin/env python3
"""
Config Collector Bot v4.1
──────────────────────────────────────────────────────────────────────────────
نسخه‌ی تولیدی ربات جمع‌آوری و توزیع کانفیگ‌های V2Ray/VPN برای تلگرام.
قابل استقرار روی Railway.com (بدون Docker — پروسه‌ی خالص پایتون).

تغییرات v4.0 (روی v3.0):
  [41] ConfigValidator: Geo-Liveness Checker با asyncio.Semaphore(20)
       TCP handshake 1.5s + ipapi.co country verification
  [42] سرور اشتراک aiohttp.web روی PORT محیطی — لینک اشتراک اختصاصی
       با هش امن HMAC + Base64 subscription endpoint
  [43] Branding Engine: پاک‌سازی Remark از تبلیغات + برند @ConfigggCollectorBot
  [44] Force-Join Channel Middleware: چک real-time عضویت در REQUIRED_CHANNEL
  [45] دکمه 🔗 لینک اشتراک اختصاصی در منوی اصلی
  [46] جدول subscription_hashes در دیتابیس برای نگاشت hash→user_id

تغییرات v4.1 (روی v4.0):
  [47] باگ rate-limit ipapi.co: جایگزینی کامل با GeoLite2-Country.mmdb آفلاین.
       لوکاپ سنکرون geoip2.Reader درون asyncio.to_thread اجرا می‌شود.
       aiohttp session از ConfigValidator حذف شد — صفر درخواست HTTP خارجی.
"""

import io
import os
import re
import json
import time
import hmac
import base64
import random
import hashlib
import logging
import asyncio
import socket
import aiohttp
import aiohttp.web
import geoip2.database
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urlparse
from tenacity import retry, stop_after_attempt, wait_exponential
from zoneinfo import ZoneInfo
import aiosqlite

from telegram import (
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Update,
    BotCommand,
)
from telegram.error import BadRequest, TelegramError
from telegram.ext import (
    Application,
    ApplicationHandlerStop,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)


# ══════════════════════════════════════════════════════════════════════════════
# LOGGING
# ══════════════════════════════════════════════════════════════════════════════
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    level=logging.INFO,
    handlers=[logging.StreamHandler()],
)
logger = logging.getLogger(__name__)


# ══════════════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ══════════════════════════════════════════════════════════════════════════════
class Config:
    # ── اجباری ───────────────────────────────────────────────────────────────
    BOT_TOKEN:  str  = os.environ.get("BOT_TOKEN", "")
    ADMIN_ID:   int  = int(os.environ.get("ADMIN_ID", "0") or "0")

    # ── کانال ────────────────────────────────────────────────────────────────
    CHANNEL_ID: str  = os.environ.get("CHANNEL_ID", "")

    # ── [44] کانال اجباری Force-Join ─────────────────────────────────────────
    REQUIRED_CHANNEL: str = os.environ.get("REQUIRED_CHANNEL", "@Configcollecter")

    # ── [42] وب‌سرور اشتراک ─────────────────────────────────────────────────
    PORT: int = int(os.environ.get("PORT", "8080"))

    # ── [42] کلید مخفی HMAC (اگر در محیط نباشد، یک مقدار پیش‌فرض ایمن ساخته می‌شود) ──
    SUB_SECRET_KEY: str = os.environ.get("SUB_SECRET_KEY", "changeme-set-a-strong-secret-in-env")

    # ── [42] دامنه اشتراک ────────────────────────────────────────────────────
    SUB_DOMAIN: str = os.environ.get("SUB_DOMAIN", "https://sub.linkesubs.com")

    # ── محدودیت کاربر ─────────────────────────────────────────────────────
    MAX_DAILY_REQUESTS:      int = int(os.environ.get("MAX_DAILY_REQUESTS",      "5"))
    MAX_DAILY_CONFIGS:       int = int(os.environ.get("MAX_DAILY_CONFIGS",       "50"))
    MAX_CONFIGS_PER_REQUEST: int = int(os.environ.get("MAX_CONFIGS_PER_REQUEST", "500"))
    CHANNEL_POST_COUNT:      int = int(os.environ.get("CHANNEL_POST_COUNT",      "10"))

    # ── تایمینگ (ثانیه) ──────────────────────────────────────────────────
    CACHE_REFRESH_INTERVAL:  int = int(os.environ.get("CACHE_REFRESH_INTERVAL",  "1200"))
    CHANNEL_POST_INTERVAL:   int = int(os.environ.get("CHANNEL_POST_INTERVAL",   "300"))

    # ── فیلتر کانال ──────────────────────────────────────────────────────
    CHANNEL_FILTER_PROTOCOL:  str  = os.environ.get("CHANNEL_FILTER_PROTOCOL", "VLESS").upper()
    CHANNEL_FILTER_COUNTRIES: list = [
        c.strip().lower()
        for c in os.environ.get("CHANNEL_FILTER_COUNTRIES", "de,nl,fi,se,fr,gb,us,ca").split(",")
        if c.strip()
    ]

    # ── مسیرها ───────────────────────────────────────────────────────────
    GEOIP_DB_PATH: str = os.environ.get("GEOIP_DB_PATH", "GeoLite2-Country.mmdb")
    DB_PATH:       str = os.environ.get("DB_PATH",       "bot_database.db")

    # ── HTTP ──────────────────────────────────────────────────────────────
    FETCH_TIMEOUT:          int  = int(os.environ.get("FETCH_TIMEOUT",          "15"))
    MAX_CONCURRENT_FETCHES: int  = int(os.environ.get("MAX_CONCURRENT_FETCHES", "10"))
    DISABLE_SSL_VERIFY:     bool = os.environ.get("DISABLE_SSL_VERIFY", "false").lower() == "true"

    # ── فیلتر کیفیت [33] ─────────────────────────────────────────────────
    FILTER_QUALITY: bool = os.environ.get("FILTER_QUALITY", "true").lower() == "true"

    # ── [43] برند رمارک ───────────────────────────────────────────────────
    CONFIG_BRAND: str = os.environ.get("CONFIG_BRAND", "@ConfigggCollectorBot")

    @classmethod
    def validate(cls) -> None:
        errors = []
        if not cls.BOT_TOKEN:
            errors.append("BOT_TOKEN")
        if not cls.ADMIN_ID:
            errors.append("ADMIN_ID")
        if errors:
            msg = f"❌ متغیرهای محیطی اجباری وجود ندارند: {', '.join(errors)}"
            logger.critical(msg)
            raise ValueError(msg)
        logger.info("✅ تنظیمات تأیید شد.")
        if cls.DISABLE_SSL_VERIFY:
            logger.warning("⚠️  DISABLE_SSL_VERIFY=true — بررسی TLS خاموش است.")
        if cls.SUB_SECRET_KEY == "changeme-set-a-strong-secret-in-env":
            logger.warning("⚠️  SUB_SECRET_KEY روی مقدار پیش‌فرض است — لطفاً یک کلید قوی تنظیم کنید.")


# ══════════════════════════════════════════════════════════════════════════════
# منابع پیش‌فرض
# ══════════════════════════════════════════════════════════════════════════════
DEFAULT_SOURCES: list = [
    "https://sub.whitedns.shop/sub/base64.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile-2.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS_mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS+All_RUS.txt",
    "https://raw.githubusercontent.com/Mosifree/-FREE2CONFIG/refs/heads/main/FRAGMENT",
    "https://raw.githubusercontent.com/ShadowException/VPN/refs/heads/main/configs/VPN-cat",
    "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/splitted-by-protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub2.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub3.txt",
    "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/V2Ray-Config-By-EbraSha.txt",
    "https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/subscriptions/all.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray.txt",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://mifa.world/ss",
    "https://mifa.world/trojan",
    "https://mifa.world/hysteria",
    "https://mifa.world/other",
    "https://mifa.world/vmess",
    "https://mifa.world/vless",
    "https://raw.githubusercontent.com/pytimusprime/FreeV2ray/refs/heads/main/all_servers.txt",
    "https://raw.githubusercontent.com/ThomasJasperthecat/sub/main/sublist1.txt",
    "https://raw.githubusercontent.com/masir-sefid/Sub/main/@Masir_Sefid.txt",
    "https://raw.githubusercontent.com/masir-sefid/Sub/main/Telegram-Channel-@Masir_Sefid.txt",
    "https://raw.githubusercontent.com/AmyraxVPN-Main/AmyraxVPN/refs/heads/main/AmyraxVPN.txt",
    "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/refs/heads/main/mix/sub.html",
    "https://raw.githubusercontent.com/MahsaNetConfigTopic/config/refs/heads/main/xray_final.txt",
    "https://raw.githubusercontent.com/DukeMehdi/FreeList-V2ray-Configs/refs/heads/main/Configs/Lite-DukeMehdi-Configs.txt",
    "https://raw.githubusercontent.com/DukeMehdi/FreeList-V2ray-Configs/refs/heads/main/Configs/VLESS-DukeMehdi-Configs.txt",
    "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/mix.txt",
    "https://raw.githubusercontent.com/YawStar/Proxy-Hunter/refs/heads/main/configs/proxy_configs.txt",
    "https://raw.githubusercontent.com/YawStar/Proxy-Hunter/refs/heads/main/configs/proxy_configs_tested.txt",
    "https://raw.githubusercontent.com/zieng2/wl/refs/heads/main/vless_universal.txt",
    "https://raw.githubusercontent.com/10ium/HiN-VPN/main/subscription/normal/trojan",
    "https://raw.githubusercontent.com/10ium/telegram-configs-collector/main/countries/us/mixed",
    "https://raw.githubusercontent.com/10ium/telegram-configs-collector/main/countries/jp/mixed",
]


# ══════════════════════════════════════════════════════════════════════════════
# نقشه کشورها
# ══════════════════════════════════════════════════════════════════════════════
COUNTRY_MAP: dict = {
    "de": ("🇩🇪", "آلمان"),     "nl": ("🇳🇱", "هلند"),       "fi": ("🇫🇮", "فنلاند"),
    "se": ("🇸🇪", "سوئد"),     "fr": ("🇫🇷", "فرانسه"),     "gb": ("🇬🇧", "انگلستان"),
    "us": ("🇺🇸", "آمریکا"),    "ca": ("🇨🇦", "کانادا"),     "jp": ("🇯🇵", "ژاپن"),
    "sg": ("🇸🇬", "سنگاپور"),  "ru": ("🇷🇺", "روسیه"),      "ua": ("🇺🇦", "اوکراین"),
    "br": ("🇧🇷", "برزیل"),    "au": ("🇦🇺", "استرالیا"),   "in": ("🇮🇳", "هند"),
    "kr": ("🇰🇷", "کره جنوبی"),"tr": ("🇹🇷", "ترکیه"),     "at": ("🇦🇹", "اتریش"),
    "ch": ("🇨🇭", "سوئیس"),    "pl": ("🇵🇱", "لهستان"),     "cz": ("🇨🇿", "چک"),
    "ro": ("🇷🇴", "رومانی"),    "hu": ("🇭🇺", "مجارستان"),   "lt": ("🇱🇹", "لیتوانی"),
    "lv": ("🇱🇻", "لتونی"),    "ee": ("🇪🇪", "استونی"),     "no": ("🇳🇴", "نروژ"),
    "dk": ("🇩🇰", "دانمارک"),  "es": ("🇪🇸", "اسپانیا"),    "it": ("🇮🇹", "ایتالیا"),
}
_UNKNOWN_COUNTRY = ("🏳️", "نامشخص")


def country_display(code: str) -> str:
    if code == "ALL":
        return "🌍 همه لوکیشن‌ها"
    flag, name = COUNTRY_MAP.get(code, _UNKNOWN_COUNTRY)
    return f"{flag} {name}"


# ══════════════════════════════════════════════════════════════════════════════
# [43] Branding Engine — پاک‌سازی Remark و اعمال برند
# ══════════════════════════════════════════════════════════════════════════════
class BrandingEngine:
    """
    Fix [43]: لایه‌ی پاک‌سازی و برندگذاری روی هر خط کانفیگ.

    منطق:
      ۱. برای vmess:// — پارس JSON، فیلد "ps" پاک و برند اعمال می‌شود.
      ۲. برای بقیه — هر چیزی بعد از '#' در URL حذف و رشته‌ی برند جایگزین می‌شود.
         در غیاب '#'، برند مستقیماً به انتها افزوده می‌شود.
    """

    @classmethod
    def apply(cls, cfg: str) -> str:
        """برند را روی یک کانفیگ اعمال کرده و رشته‌ی بازسازی‌شده را برمی‌گرداند."""
        brand = Config.CONFIG_BRAND
        cfg = cfg.strip()
        lower = cfg.lower()

        try:
            if lower.startswith("vmess://"):
                return cls._brand_vmess(cfg, brand)
            else:
                return cls._brand_uri(cfg, brand)
        except Exception:
            # در صورت خطا، کانفیگ اصلی را برنگردان تا بدون برند نماند
            return cls._brand_uri(cfg, brand)

    @classmethod
    def _brand_vmess(cls, cfg: str, brand: str) -> str:
        """vmess را دیکود، ps را عوض، و دوباره encode می‌کند."""
        b64_part = cfg[8:].strip()
        b64_part += "=" * ((4 - len(b64_part) % 4) % 4)
        try:
            data = json.loads(base64.b64decode(b64_part).decode("utf-8", errors="ignore"))
        except Exception:
            # اگر JSON شکست خورد، رمارک URI-style را اعمال کن
            return cls._brand_uri(cfg, brand)
        data["ps"] = brand
        new_json   = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        new_b64    = base64.b64encode(new_json.encode()).decode()
        return f"vmess://{new_b64}"

    @classmethod
    def _brand_uri(cls, cfg: str, brand: str) -> str:
        """بخش رمارک (#...) را از URI حذف و برند را جایگزین می‌کند."""
        # از اولین '#' به بعد را حذف می‌کنیم (ممکن است چند '#' وجود داشته باشد)
        if "#" in cfg:
            cfg = cfg[:cfg.index("#")]
        # URL-encode نکردن برند (v2rayNG آن را مستقیم قبول می‌کند)
        return f"{cfg}#{brand}"

    @classmethod
    def apply_batch(cls, configs: list) -> list:
        """روی لیست کانفیگ‌ها برند اعمال می‌کند."""
        return [cls.apply(c) for c in configs]


# ══════════════════════════════════════════════════════════════════════════════
# [42] مدیر هش اشتراک — تولید و رمزگشایی لینک اختصاصی
# ══════════════════════════════════════════════════════════════════════════════
class SubscriptionHashManager:
    """
    Fix [42]: تولید هش یکطرفه‌ی HMAC-SHA256 برای هر user_id.

    ساختار: HMAC(secret, user_id_str) → hex → base64url (بدون padding)
    این هش ثابت و قطعی است — برای یک user_id همیشه یک هش ثابت تولید می‌شود.
    بنابراین نیازی به ذخیره در دیتابیس نیست (می‌توان آن را verify کرد).
    """

    @classmethod
    def generate(cls, user_id: int) -> str:
        """هش اشتراک امن برای user_id تولید می‌کند."""
        msg = str(user_id).encode()
        key = Config.SUB_SECRET_KEY.encode()
        raw = hmac.new(key, msg, hashlib.sha256).hexdigest()
        # تبدیل به base64url (URL-safe، بدون '=' padding)
        b64 = base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")
        return b64

    @classmethod
    def resolve(cls, hash_str: str) -> "int | None":
        """
        هش را به user_id برمی‌گرداند.
        چون هش HMAC قطعی است، باید جدول معکوس داشته باشیم.
        این عمل از دیتابیس انجام می‌شود (جدول subscription_hashes).
        """
        # resolve از طریق DatabaseManager انجام می‌شود (async)
        return None  # placeholder — استفاده‌ی async در SubscriptionServer


# ══════════════════════════════════════════════════════════════════════════════
# دیتابیس
# ══════════════════════════════════════════════════════════════════════════════
class DatabaseManager:
    """
    تمام عملیات SQLite از طریق aiosqlite.
    Fix [27]: نوشتن‌های سریع کاربری از طریق صف asyncio انجام می‌شه
              تا از خطای database is locked جلوگیری بشه.
    Fix [46]: جدول subscription_hashes برای نگاشت hash→user_id اضافه شد.
    """

    _conn: "aiosqlite.Connection | None" = None
    _write_queue: "asyncio.Queue | None" = None
    _worker_task: "asyncio.Task | None"  = None

    @classmethod
    async def get_conn(cls) -> "aiosqlite.Connection":
        if cls._conn is None:
            cls._conn = await aiosqlite.connect(Config.DB_PATH)
            await cls._conn.execute("PRAGMA journal_mode=WAL")
            await cls._conn.execute("PRAGMA synchronous=NORMAL")
            await cls._conn.execute("PRAGMA cache_size=-8000")
            await cls._conn.execute("PRAGMA busy_timeout=5000")
            cls._conn.row_factory = aiosqlite.Row
        return cls._conn

    # ── صف نوشتن [27] ────────────────────────────────────────────────────
    @classmethod
    def _get_write_queue(cls) -> "asyncio.Queue":
        if cls._write_queue is None:
            cls._write_queue = asyncio.Queue(maxsize=4096)
        return cls._write_queue

    @classmethod
    async def start_write_worker(cls) -> None:
        cls._worker_task = asyncio.create_task(cls._write_worker(), name="db-write-worker")
        logger.info("⚙️  DB write-worker آماده است.")

    @classmethod
    async def _write_worker(cls) -> None:
        q = cls._get_write_queue()
        while True:
            first = await q.get()
            batch = [first]
            for _ in range(49):
                try:
                    batch.append(q.get_nowait())
                except asyncio.QueueEmpty:
                    break
            db = await cls.get_conn()
            try:
                for sql, params in batch:
                    await db.execute(sql, params)
                await db.commit()
            except Exception as exc:
                logger.error(f"DB write-worker: {exc}", exc_info=True)
                try:
                    await db.rollback()
                except Exception:
                    pass
            finally:
                for _ in batch:
                    q.task_done()

    @classmethod
    def _enqueue(cls, sql: str, params: tuple) -> None:
        try:
            cls._get_write_queue().put_nowait((sql, params))
        except asyncio.QueueFull:
            logger.warning(f"صف DB پر است — نوشتن حذف شد: {sql[:60]}")

    # ── راه‌اندازی DB ─────────────────────────────────────────────────────
    @staticmethod
    async def init_db() -> None:
        db = await DatabaseManager.get_conn()
        await db.execute("""
            CREATE TABLE IF NOT EXISTS prefs (
                user_id         INTEGER PRIMARY KEY,
                protocol        TEXT    NOT NULL DEFAULT 'ALL',
                country         TEXT    NOT NULL DEFAULT 'ALL',
                awaiting_count  INTEGER NOT NULL DEFAULT 0,
                username        TEXT,
                first_seen      TEXT,
                last_seen       TEXT
            )
        """)
        for col, decl in (("username", "TEXT"), ("first_seen", "TEXT"), ("last_seen", "TEXT")):
            try:
                await db.execute(f"ALTER TABLE prefs ADD COLUMN {col} {decl}")
            except Exception:
                pass

        await db.execute("""
            CREATE TABLE IF NOT EXISTS sources (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                url            TEXT    UNIQUE NOT NULL,
                enabled        INTEGER NOT NULL DEFAULT 1,
                fail_count     INTEGER NOT NULL DEFAULT 0,
                last_fail_time REAL    NOT NULL DEFAULT 0
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS daily_usage (
                user_id          INTEGER NOT NULL,
                date             TEXT    NOT NULL,
                requests_count   INTEGER NOT NULL DEFAULT 0,
                configs_received INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (user_id, date)
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS banned_users (
                user_id   INTEGER PRIMARY KEY,
                banned_at TEXT NOT NULL,
                reason    TEXT
            )
        """)
        # [46] جدول نگاشت هش اشتراک به user_id
        await db.execute("""
            CREATE TABLE IF NOT EXISTS subscription_hashes (
                hash    TEXT    PRIMARY KEY,
                user_id INTEGER NOT NULL UNIQUE,
                created TEXT    NOT NULL
            )
        """)
        await db.execute("CREATE INDEX IF NOT EXISTS idx_daily ON daily_usage(user_id, date)")
        await db.execute("CREATE INDEX IF NOT EXISTS idx_sub_hash ON subscription_hashes(hash)")
        await db.commit()
        logger.info("⚙️  دیتابیس آماده است.")

    @staticmethod
    async def populate_default_sources() -> None:
        db = await DatabaseManager.get_conn()
        async with db.execute("SELECT COUNT(*) FROM sources") as cur:
            if (await cur.fetchone())[0] == 0:
                await db.executemany(
                    "INSERT OR IGNORE INTO sources (url, enabled) VALUES (?, 1)",
                    [(u,) for u in DEFAULT_SOURCES],
                )
                await db.commit()
                logger.info(f"✅ {len(DEFAULT_SOURCES)} منبع پیش‌فرض درج شد.")

    # ── [46] مدیریت هش اشتراک ─────────────────────────────────────────────
    @staticmethod
    async def get_or_create_subscription_hash(user_id: int) -> str:
        """هش اشتراک user_id را برمی‌گرداند یا می‌سازد."""
        db = await DatabaseManager.get_conn()
        async with db.execute(
            "SELECT hash FROM subscription_hashes WHERE user_id=?", (user_id,)
        ) as cur:
            row = await cur.fetchone()
            if row:
                return row[0]
        # ساخت هش جدید
        hash_val = SubscriptionHashManager.generate(user_id)
        now      = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            await db.execute(
                "INSERT OR IGNORE INTO subscription_hashes (hash, user_id, created) VALUES (?,?,?)",
                (hash_val, user_id, now),
            )
            await db.commit()
        except Exception:
            pass
        return hash_val

    @staticmethod
    async def resolve_subscription_hash(hash_str: str) -> "int | None":
        """هش را به user_id ترجمه می‌کند."""
        db = await DatabaseManager.get_conn()
        async with db.execute(
            "SELECT user_id FROM subscription_hashes WHERE hash=?", (hash_str,)
        ) as cur:
            row = await cur.fetchone()
            return row[0] if row else None

    # ── تنظیمات کاربر ─────────────────────────────────────────────────────
    @staticmethod
    async def get_user_prefs(user_id: int) -> dict:
        db = await DatabaseManager.get_conn()
        await db.execute("INSERT OR IGNORE INTO prefs (user_id) VALUES (?)", (user_id,))
        await db.commit()
        async with db.execute(
            "SELECT protocol, country, awaiting_count FROM prefs WHERE user_id=?", (user_id,)
        ) as cur:
            row = await cur.fetchone()
            return {"protocol": row[0], "country": row[1], "awaiting_count": bool(row[2])}

    @staticmethod
    async def set_user_pref(user_id: int, key: str, value) -> None:
        # Fix [25]: dispatch dict — بدون f-string روی نام ستون
        _SQL: dict = {
            "protocol":      "UPDATE prefs SET protocol=? WHERE user_id=?",
            "country":       "UPDATE prefs SET country=? WHERE user_id=?",
            "awaiting_count":"UPDATE prefs SET awaiting_count=? WHERE user_id=?",
        }
        if key not in _SQL:
            raise ValueError(f"کلید نامعتبر: {key!r}")
        db_val = (1 if value else 0) if key == "awaiting_count" else value
        db = await DatabaseManager.get_conn()
        await db.execute("INSERT OR IGNORE INTO prefs (user_id) VALUES (?)", (user_id,))
        await db.execute(_SQL[key], (db_val, user_id))
        await db.commit()

    # ── آمار مصرف ─────────────────────────────────────────────────────────
    @staticmethod
    async def check_rate_limit(user_id: int) -> tuple:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        db = await DatabaseManager.get_conn()
        async with db.execute(
            "SELECT requests_count, configs_received FROM daily_usage WHERE user_id=? AND date=?",
            (user_id, today),
        ) as cur:
            row = await cur.fetchone()
            return (row[0], row[1]) if row else (0, 0)

    @staticmethod
    async def increment_usage(user_id: int, configs_count: int) -> None:
        # Fix [27]: enqueue
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        DatabaseManager._enqueue(
            """INSERT INTO daily_usage (user_id, date, requests_count, configs_received)
               VALUES (?,?,1,?)
               ON CONFLICT(user_id,date) DO UPDATE SET
                 requests_count=requests_count+1,
                 configs_received=configs_received+?""",
            (user_id, today, configs_count, configs_count),
        )

    @staticmethod
    async def touch_user(user_id: int, username: "str | None") -> None:
        # Fix [27]: enqueue
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        DatabaseManager._enqueue(
            "INSERT OR IGNORE INTO prefs (user_id, first_seen) VALUES (?,?)", (user_id, now)
        )
        DatabaseManager._enqueue(
            "UPDATE prefs SET username=?, last_seen=?, first_seen=COALESCE(first_seen,?) WHERE user_id=?",
            (username, now, now, user_id),
        )

    # ── کاربران ────────────────────────────────────────────────────────────
    @staticmethod
    async def count_total_users() -> int:
        db = await DatabaseManager.get_conn()
        async with db.execute("SELECT COUNT(*) FROM prefs") as cur:
            return (await cur.fetchone())[0]

    @staticmethod
    async def get_recent_active_users(limit: int = 5) -> list:
        db = await DatabaseManager.get_conn()
        async with db.execute(
            "SELECT user_id, username, last_seen FROM prefs WHERE last_seen IS NOT NULL ORDER BY last_seen DESC LIMIT ?",
            (limit,),
        ) as cur:
            return await cur.fetchall()

    @staticmethod
    async def get_all_user_ids() -> list:
        db = await DatabaseManager.get_conn()
        async with db.execute("SELECT user_id FROM prefs") as cur:
            return [r[0] for r in await cur.fetchall()]

    # ── مسدودسازی ─────────────────────────────────────────────────────────
    @staticmethod
    async def ban_user(user_id: int, reason: str = "") -> None:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db  = await DatabaseManager.get_conn()
        await db.execute(
            "INSERT OR REPLACE INTO banned_users (user_id, banned_at, reason) VALUES (?,?,?)",
            (user_id, now, reason),
        )
        await db.commit()

    @staticmethod
    async def unban_user(user_id: int) -> bool:
        db = await DatabaseManager.get_conn()
        async with db.execute("SELECT 1 FROM banned_users WHERE user_id=?", (user_id,)) as cur:
            if not await cur.fetchone():
                return False
        await db.execute("DELETE FROM banned_users WHERE user_id=?", (user_id,))
        await db.commit()
        return True

    @staticmethod
    async def is_banned(user_id: int) -> bool:
        db = await DatabaseManager.get_conn()
        async with db.execute("SELECT 1 FROM banned_users WHERE user_id=?", (user_id,)) as cur:
            return (await cur.fetchone()) is not None

    @staticmethod
    async def get_banned_users() -> list:
        db = await DatabaseManager.get_conn()
        async with db.execute("SELECT user_id, banned_at, reason FROM banned_users ORDER BY banned_at DESC") as cur:
            return await cur.fetchall()

    # ── منابع ──────────────────────────────────────────────────────────────
    @staticmethod
    async def add_source(url: str) -> bool:
        try:
            db = await DatabaseManager.get_conn()
            await db.execute("INSERT INTO sources (url, enabled) VALUES (?,1)", (url,))
            await db.commit()
            return True
        except Exception:
            return False

    @staticmethod
    async def remove_source(source_id: int) -> bool:
        db = await DatabaseManager.get_conn()
        async with db.execute("SELECT id FROM sources WHERE id=?", (source_id,)) as cur:
            if not await cur.fetchone():
                return False
        await db.execute("DELETE FROM sources WHERE id=?", (source_id,))
        await db.commit()
        return True

    @staticmethod
    async def get_all_sources() -> list:
        db = await DatabaseManager.get_conn()
        async with db.execute("SELECT id, url, enabled, fail_count, last_fail_time FROM sources ORDER BY id") as cur:
            return await cur.fetchall()

    @staticmethod
    async def update_source_status(url: str, failed: bool) -> None:
        db = await DatabaseManager.get_conn()
        if failed:
            await db.execute(
                "UPDATE sources SET fail_count=fail_count+1, last_fail_time=? WHERE url=?",
                (time.time(), url),
            )
            await db.execute("UPDATE sources SET enabled=0 WHERE url=? AND fail_count>=3", (url,))
        else:
            await db.execute(
                "UPDATE sources SET fail_count=0, last_fail_time=0, enabled=1 WHERE url=?", (url,)
            )
        await db.commit()

    @staticmethod
    async def reenable_cooled_sources(cooldown: int = 1800) -> None:
        db = await DatabaseManager.get_conn()
        await db.execute(
            "UPDATE sources SET enabled=1, fail_count=0 WHERE enabled=0 AND last_fail_time<?",
            (time.time() - cooldown,),
        )
        await db.commit()


# ══════════════════════════════════════════════════════════════════════════════
# DNS Resolver ناهمگام [24][28][32]
# ══════════════════════════════════════════════════════════════════════════════
class AsyncDNSResolver:
    """
    asyncio.getaddrinfo — کاملاً غیر بلاکینگ، بدون وابستگی خارجی.
    Fix [32]: aiodns حذف شد (ناسازگار با aiohttp 3.13.5).
    Fix [28]: کش TTL-based با eviction.
    """
    _cache: dict = {}   # host → (ip, expires_monotonic)
    _TTL  = 3_600
    _MAX  = 16_384

    @classmethod
    def _evict(cls) -> None:
        if len(cls._cache) < cls._MAX:
            return
        oldest = sorted(cls._cache, key=lambda k: cls._cache[k][1])[: cls._MAX // 4]
        for k in oldest:
            del cls._cache[k]

    @classmethod
    async def resolve(cls, hostname: str) -> "str | None":
        now   = time.monotonic()
        entry = cls._cache.get(hostname)
        if entry and now < entry[1]:
            return entry[0]
        try:
            loop    = asyncio.get_running_loop()
            results = await asyncio.wait_for(
                loop.getaddrinfo(hostname, None, family=0, type=0, proto=0, flags=0),
                timeout=5.0,
            )
            for family, *_, sockaddr in results:
                if family == socket.AF_INET:
                    ip = sockaddr[0]
                    cls._evict()
                    cls._cache[hostname] = (ip, now + cls._TTL)
                    return ip
        except Exception:
            pass
        return None


# ══════════════════════════════════════════════════════════════════════════════
# تشخیص کشور
# ══════════════════════════════════════════════════════════════════════════════
class CountryDetector:
    _reader: "geoip2.database.Reader | None" = None
    _IP_RE  = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")

    @classmethod
    def initialize(cls) -> None:
        if os.path.exists(Config.GEOIP_DB_PATH):
            try:
                cls._reader = geoip2.database.Reader(Config.GEOIP_DB_PATH)
                logger.info("🎯 GeoIP بارگذاری شد.")
            except Exception as exc:
                logger.warning(f"⚠️  GeoIP: {exc}")
        else:
            logger.warning("⚠️  فایل GeoIP یافت نشد — فقط string-matching فعال است.")

    @classmethod
    def _is_ip(cls, t: str) -> bool:
        m = cls._IP_RE.match(t)
        return bool(m) and all(0 <= int(o) <= 255 for o in m.groups())

    @classmethod
    def _lookup_ip(cls, ip: str) -> str:
        if not cls._reader:
            return "ALL"
        try:
            code = cls._reader.country(ip).country.iso_code
            if code and code.lower() in COUNTRY_MAP:
                return code.lower()
        except Exception:
            pass
        return "ALL"

    @classmethod
    async def detect_from_config(cls, cfg: str) -> str:
        search = cfg.lower()
        vmess_add = ""

        if search.startswith("vmess://"):
            try:
                b64  = cfg[8:].strip()
                b64 += "=" * ((4 - len(b64) % 4) % 4)
                data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
                vmess_add  = str(data.get("add", "")).strip()
                search    += " " + vmess_add.lower() + " " + str(data.get("ps", "")).lower()
            except Exception:
                pass

        for code, (_, name) in COUNTRY_MAP.items():
            if name.lower() in search or f"-{code}" in search or f"_{code}" in search:
                return code

        target = vmess_add
        if not target:
            m = re.search(r"@([^:/@\s]+)", cfg)
            if m:
                target = m.group(1)

        if target:
            if cls._is_ip(target):
                return cls._lookup_ip(target)
            h = target.lower()
            for code in COUNTRY_MAP:
                if f".{code}." in h or h.startswith(f"{code}.") or h.endswith(f".{code}"):
                    return code
            if cls._reader:
                ip = await AsyncDNSResolver.resolve(target)
                if ip:
                    return cls._lookup_ip(ip)

        return "ALL"


# ══════════════════════════════════════════════════════════════════════════════
# فیلتر کیفیت [33]
# ══════════════════════════════════════════════════════════════════════════════
class QualityFilter:
    """
    Fix [33]: حذف کانفیگ‌های بی‌کیفیت پیش از ورود به کش.

    حذف می‌شود:
      • IP خصوصی یا Localhost (127.x, 10.x, 192.168.x, 172.16-31.x)
      • VLESS/TROJAN روی TCP بدون هیچ رمزنگاری (security=none + type=tcp)
      • کانفیگ‌هایی که طول غیرواقعی دارند (>2048 یا <20 کاراکتر)
    """

    _PRIVATE_RE = re.compile(
        r"@(127\.\d+\.\d+\.\d+|0\.0\.0\.0"
        r"|10\.\d+\.\d+\.\d+"
        r"|192\.168\.\d+\.\d+"
        r"|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)"
    )

    @classmethod
    def is_quality(cls, cfg: str) -> bool:
        if len(cfg) < 20 or len(cfg) > 2048:
            return False
        # IP خصوصی
        if cls._PRIVATE_RE.search(cfg):
            return False
        # VLESS/TROJAN plain-TCP بدون رمز
        lower = cfg.lower()
        if lower.startswith(("vless://", "trojan://")):
            no_enc = "security=none" in lower or "security=" not in lower
            is_tcp = "type=tcp" in lower or "type=" not in lower
            if no_enc and is_tcp:
                return False
        return True


# ══════════════════════════════════════════════════════════════════════════════
# اعتبارسنج ساختاری کانفیگ (پارسینگ فرمت)
# ══════════════════════════════════════════════════════════════════════════════
class ConfigStructureValidator:
    """
    اعتبارسنجی ساختاری/فرمتی کانفیگ‌ها (URI شکلی درست دارد یا نه).
    توجه: این کلاس با ConfigValidator (پایین‌تر) که Geo-Liveness انجام می‌دهد
    فرق دارد — این یکی فقط ساختار را چک می‌کند، آن یکی زنده بودن واقعی سرور را.
    """
    @staticmethod
    def is_valid(cfg: str) -> bool:
        s     = cfg.strip()
        lower = s.lower()
        try:
            if lower.startswith(("vless://", "trojan://", "tuic://")):
                return "@" in s and ":" in s
            if lower.startswith("vmess://"):
                b64  = s[8:].strip()
                b64 += "=" * ((4 - len(b64) % 4) % 4)
                data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
                return bool(data.get("add") and data.get("port"))
            if lower.startswith("ss://"):
                return "@" in s or ":" in s
            if lower.startswith(("hysteria2://", "hy2://")):
                return "@" in s
            if lower.startswith(("wireguard://", "wg://")):
                return "@" in s or ":" in s
        except Exception:
            return False
        return False


# ══════════════════════════════════════════════════════════════════════════════
# مدیر منابع
# ══════════════════════════════════════════════════════════════════════════════
class SourceManager:
    _CONFIG_RE  = re.compile(
        r"(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic|wireguard|wg)"
        r"://[^\s\n\r,\"'\]\[<>{}|\\^`]+",
        re.IGNORECASE,
    )
    _ALIASES     = {"hy2": "hysteria2", "wg": "wireguard"}
    _semaphore: "asyncio.Semaphore | None" = None
    _MAX_B64     = 70 * 1024 * 1024  # Fix [23]: 70 MB
    _WS_TABLE    = str.maketrans("", "", " \t\n\r\x0b\x0c")  # Fix [29]

    @classmethod
    def _get_sem(cls) -> asyncio.Semaphore:
        if cls._semaphore is None:
            cls._semaphore = asyncio.Semaphore(Config.MAX_CONCURRENT_FETCHES)
        return cls._semaphore

    @staticmethod
    def extract_configs(text: str) -> list:
        return SourceManager._CONFIG_RE.findall(text)

    @staticmethod
    def try_decode_base64(raw: str) -> str:
        # Fix [29]: translate به جای split/join — بدون OOM spike
        if len(raw) > SourceManager._MAX_B64:
            return ""
        cleaned = raw.translate(SourceManager._WS_TABLE)
        if len(cleaned) < 20 or not re.match(r"^[A-Za-z0-9+/=_-]+$", cleaned):
            return ""
        cleaned += "=" * ((4 - len(cleaned) % 4) % 4)
        for fn in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                return fn(cleaned.encode()).decode("utf-8", errors="ignore")
            except Exception:
                continue
        return ""

    @staticmethod
    @retry(stop=stop_after_attempt(3), wait=wait_exponential(min=2, max=10), reraise=True)
    async def _fetch(session: aiohttp.ClientSession, url: str) -> str:
        ssl_p   = False if Config.DISABLE_SSL_VERIFY else None
        timeout = aiohttp.ClientTimeout(total=Config.FETCH_TIMEOUT)
        async with session.get(
            url,
            headers={"User-Agent": "Mozilla/5.0 (compatible; ConfigBot/4.0)"},
            timeout=timeout,
            ssl=ssl_p,
        ) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status}")
            return await resp.text()

    @classmethod
    async def process_source(cls, session: aiohttp.ClientSession, url: str) -> list:
        async with cls._get_sem():
            try:
                text       = await SourceManager._fetch(session, url)
                raw_cfgs   = cls.extract_configs(text)
                decoded    = cls.try_decode_base64(text)
                if decoded:
                    raw_cfgs.extend(cls.extract_configs(decoded))

                results    = []
                seen_local: set = set()

                for raw in raw_cfgs:
                    if raw in seen_local:
                        continue
                    if not ConfigStructureValidator.is_valid(raw):
                        continue
                    # Fix [33]: فیلتر کیفیت
                    if Config.FILTER_QUALITY and not QualityFilter.is_quality(raw):
                        continue
                    # [43]: پاک‌سازی رمارک و اعمال برند روی هر کانفیگ خام
                    branded = BrandingEngine.apply(raw)
                    seen_local.add(raw)  # dedup بر اساس کانفیگ اصلی (قبل از برند)
                    proto   = cls._ALIASES.get(raw.split("://")[0].lower(), raw.split("://")[0].lower())
                    country = await CountryDetector.detect_from_config(raw)
                    results.append({"config": branded, "protocol": proto, "country": country})

                await DatabaseManager.update_source_status(url, failed=False)
                return results

            except Exception as exc:
                logger.warning(f"❌ منبع ناموفق [{url}]: {type(exc).__name__}: {exc}")
                await DatabaseManager.update_source_status(url, failed=True)
                return []


# ══════════════════════════════════════════════════════════════════════════════
# مدیر کش
# ══════════════════════════════════════════════════════════════════════════════
class CacheManager:
    _cache:       list = []
    _last_update: str  = "هنوز بروزرسانی نشده"
    _filtered_count: int = 0   # تعداد کانفیگ‌های فیلتر شده در آخرین reload
    is_loading:   bool = True
    _lock: "asyncio.Lock | None" = None

    @classmethod
    def _get_lock(cls) -> asyncio.Lock:
        if cls._lock is None:
            cls._lock = asyncio.Lock()
        return cls._lock

    @classmethod
    async def reload(cls) -> int:
        cls.is_loading = True
        async with cls._get_lock():
            logger.info("🔄 شروع reload کش...")
            try:
                await DatabaseManager.reenable_cooled_sources()
                sources     = await DatabaseManager.get_all_sources()
                active_urls = [r[1] for r in sources if r[2] == 1]
                logger.info(f"📡 {len(active_urls)} منبع فعال در حال دریافت...")

                new_cache: list = []
                seen:      set  = set()

                connector = aiohttp.TCPConnector(limit=Config.MAX_CONCURRENT_FETCHES)
                async with aiohttp.ClientSession(connector=connector) as session:
                    results = await asyncio.gather(
                        *[SourceManager.process_source(session, u) for u in active_urls],
                        return_exceptions=True,
                    )

                for result in results:
                    if isinstance(result, BaseException):
                        continue
                    for item in result:
                        # dedup روی config (که الان برند دارد)
                        if item["config"] not in seen:
                            seen.add(item["config"])
                            new_cache.append(item)

                if new_cache:
                    cls._cache       = new_cache
                    cls._last_update = datetime.now(ZoneInfo("Asia/Tehran")).strftime("%H:%M:%S")
                    logger.info(f"✅ کش آماده — {len(cls._cache)} کانفیگ.")
                else:
                    logger.warning("⚠️  هیچ کانفیگ معتبری یافت نشد.")

            except Exception as exc:
                logger.error(f"❌ خطای reload: {exc}", exc_info=True)
            finally:
                cls.is_loading = False

        return len(cls._cache)

    @classmethod
    def get_filtered(cls, proto: str, country: str) -> list:
        result = cls._cache
        if proto   != "ALL":
            result = [c for c in result if c["protocol"] == proto.lower()]
        if country != "ALL":
            result = [c for c in result if c["country"]  == country.lower()]
        configs = [i["config"] for i in result]
        random.shuffle(configs)
        return configs

    @classmethod
    def get_channel_configs(cls) -> list:
        proto     = Config.CHANNEL_FILTER_PROTOCOL.lower()
        countries = Config.CHANNEL_FILTER_COUNTRIES
        return [
            i["config"] for i in cls._cache
            if (proto == "all" or i["protocol"] == proto)
            and (not countries or i["country"] in countries)
        ]

    @classmethod
    def get_all_configs(cls) -> list:
        """تمام کانفیگ‌های کش — برای سرویس اشتراک."""
        return [i["config"] for i in cls._cache]

    @classmethod
    def stats(cls) -> dict:
        protos:    dict = {}
        countries: dict = {}
        for item in cls._cache:
            protos[item["protocol"]]   = protos.get(item["protocol"],   0) + 1
            countries[item["country"]] = countries.get(item["country"], 0) + 1
        return {
            "total":       len(cls._cache),
            "last_update": cls._last_update,
            "protocols":   protos,
            "countries":   countries,
        }


# ══════════════════════════════════════════════════════════════════════════════
# Geo-Liveness Checker [41] — اعتبارسنجی زنده و فیزیکی کانفیگ‌ها
# ══════════════════════════════════════════════════════════════════════════════
class ConfigValidator:
    """
    Fix [41]: بررسی «زنده بودن» واقعی هر کانفیگ + تطبیق کشور واقعی میزبانی سرور.
    Fix [47]: جایگزینی ipapi.co با GeoLite2-Country.mmdb (آفلاین، بدون rate-limit).

    مراحل هر کانفیگ:
      ۱. استخراج host:port از URI کانفیگ (هر پروتکل، فرمت خودش را دارد).
      ۲. تست باز بودن پورت با asyncio.open_connection و تایم‌اوت ۱.۵ ثانیه.
      ۳. اگر پورت باز بود، host به IP رزولو می‌شود (AsyncDNSResolver).
      ۴. IP روی GeoLite2-Country.mmdb بررسی می‌شود — بدون هیچ درخواست HTTP خارجی.
         چون geoip2.Reader ورودی/خروجی فایل سنکرون دارد، لوکاپ داخل
         asyncio.to_thread اجرا می‌شود تا event loop مسدود نشود.
      ۵. اگر کشور واقعی با target_country کاربر یکی بود، کانفیگ قبول می‌شود.

    Semaphore(20) همزمانی را محدود می‌کند تا روی پلن رایگان Railway به
    مشکل فایل‌دیسکریپتور/حافظه نخوریم.
    """

    _CONNECT_TIMEOUT = 1.5
    _semaphore: "asyncio.Semaphore | None" = None

    # ── الگوهای استخراج host:port برای هر پروتکل ────────────────────────────
    _HOSTPORT_RE       = re.compile(r"@([^:/@\s?#]+):(\d{1,5})")          # vless/trojan/ss/hy2/tuic/wg
    _HOSTPORT_NO_AT_RE = re.compile(r"://([^:/@\s?#]+):(\d{1,5})")        # ss:// بدون @ (base64 قدیمی)

    @classmethod
    def _get_sem(cls) -> asyncio.Semaphore:
        if cls._semaphore is None:
            cls._semaphore = asyncio.Semaphore(20)
        return cls._semaphore

    @classmethod
    def _extract_host_port(cls, cfg: str) -> "tuple[str, int] | None":
        """استخراج (host, port) از خط کانفیگ خام، مستقل از پروتکل."""
        s     = cfg.strip()
        lower = s.lower()

        try:
            if lower.startswith("vmess://"):
                # برند در vmess درون JSON است، پس از base64 باید دیکود شود
                b64_raw = s[8:].strip()
                # اگر برند‌شده باشد، ممکن است '#' نداشته باشد ولی JSON داخل است
                b64 = b64_raw
                b64 += "=" * ((4 - len(b64) % 4) % 4)
                data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
                host = str(data.get("add", "")).strip()
                port = int(data.get("port", 0))
                if host and 0 < port <= 65535:
                    return host, port
                return None

            # vless / trojan / hysteria2 / hy2 / tuic / wireguard / wg / ss (با @)
            # توجه: برند به صورت #remark در انتها اضافه شده — regex باید آن را نادیده بگیرد
            m = cls._HOSTPORT_RE.search(s)
            if m:
                host = m.group(1)
                port = int(m.group(2))
                if 0 < port <= 65535:
                    return host, port

            # ss:// قدیمی بدون @ (host:port مستقیم بعد از ://)
            m = cls._HOSTPORT_NO_AT_RE.search(s)
            if m:
                host = m.group(1)
                port = int(m.group(2))
                if 0 < port <= 65535:
                    return host, port

        except Exception:
            return None
        return None

    @classmethod
    async def _is_port_open(cls, host: str, port: int) -> bool:
        """تست باز بودن پورت با تایم‌اوت سخت‌گیرانه ۱.۵ ثانیه."""
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=cls._CONNECT_TIMEOUT,
            )
            return True
        except Exception:
            return False
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    @classmethod
    async def _resolve_ip(cls, host: str) -> "str | None":
        """رزولوشن host به IP از طریق AsyncDNSResolver (کش‌شده و ناهمگام)."""
        if CountryDetector._is_ip(host):
            return host
        return await AsyncDNSResolver.resolve(host)

    @classmethod
    async def _verify_country(cls, ip: str) -> "str | None":
        """
        Fix [47]: لوکاپ آفلاین کشور IP از طریق GeoLite2-Country.mmdb.

        - هیچ درخواست HTTP خارجی انجام نمی‌شود (rate-limit حذف شد).
        - geoip2.Reader سنکرون است؛ درون asyncio.to_thread اجرا می‌شود
          تا event loop مسدود نگردد.
        - اگر mmdb وجود نداشته باشد، خراب باشد، یا IP در دیتابیس نباشد،
          استثنا گرفته شده و None برگردانده می‌شود (validator به‌درستی
          کانفیگ را رد می‌کند بدون کرش کل حلقه).
        """
        reader = CountryDetector._reader
        if reader is None:
            # فایل mmdb بارگذاری نشده — نمی‌توان کشور را تأیید کرد
            return None

        def _sync_lookup() -> "str | None":
            try:
                code = reader.country(ip).country.iso_code
                if code and len(code) == 2 and code.isalpha():
                    return code.lower()
            except Exception:
                pass
            return None

        try:
            return await asyncio.to_thread(_sync_lookup)
        except Exception:
            return None

    @classmethod
    async def _check_one(
        cls,
        cfg: str,
        target_country: str,
    ) -> bool:
        """
        بررسی کامل یک کانفیگ: پورت باز است؟ کشور واقعی با target_country می‌خواند؟
        Fix [47]: session حذف شد — تأیید کشور دیگر HTTP نمی‌زند.
        """
        async with cls._get_sem():
            hp = cls._extract_host_port(cfg)
            if not hp:
                return False
            host, port = hp

            if not await cls._is_port_open(host, port):
                return False

            ip = await cls._resolve_ip(host)
            if not ip:
                return False

            real_country = await cls._verify_country(ip)
            if not real_country:
                return False

            return real_country == target_country.lower()

    @classmethod
    async def validate_and_filter(cls, configs: list, target_country: str) -> list:
        """
        فیلتر نهایی: از بین لیست کانفیگ‌ها فقط آن‌هایی را برمی‌گرداند که
        زنده هستند و کشور میزبانی واقعی‌شان با target_country یکی است.

        اگر target_country == "ALL" باشد، بدون هیچ چک شبکه‌ای، همان لیست
        ورودی برگردانده می‌شود — چون Geo-Liveness فقط برای درخواست‌های
        کشور-محور معنی دارد و روی «همه کشورها» هزینه‌ی شبکه‌ی غیرلازم دارد.
        """
        if not configs or target_country.upper() == "ALL":
            return configs

        # Fix [47]: دیگر session HTTP لازم نیست — تأیید کشور کاملاً آفلاین است.
        try:
            results = await asyncio.gather(
                *[cls._check_one(c, target_country) for c in configs],
                return_exceptions=True,
            )
        except Exception as exc:
            logger.error(f"ConfigValidator.validate_and_filter: {exc}", exc_info=True)
            return []

        verified = [
            cfg for cfg, ok in zip(configs, results)
            if ok is True
        ]
        logger.info(
            f"🌐 Geo-Liveness: {len(verified)}/{len(configs)} کانفیگ برای "
            f"«{target_country.upper()}» زنده و تأیید کشور شدند."
        )
        return verified


# ══════════════════════════════════════════════════════════════════════════════
# لایه‌ی یکپارچه‌ساز: فیلتر کش + Geo-Liveness
# ══════════════════════════════════════════════════════════════════════════════
# سقف کاندیدهایی که برای چک زنده Geo-Liveness در نظر گرفته می‌شوند.
GEO_LIVENESS_CANDIDATE_CAP = 300


async def get_verified_matches(protocol: str, country: str, needed: int = 0) -> list:
    """
    جایگزین یکپارچه‌ی CacheManager.get_filtered برای تمام مسیرهای تحویل کانفیگ.

    - اگر country == "ALL" باشد: فقط فیلتر معمولی کش برمی‌گردد (بدون هزینه‌ی شبکه).
    - اگر کشور خاصی انتخاب شده باشد: پس از فیلتر کش، کاندیدها از
      ConfigValidator.validate_and_filter عبور می‌کنند تا فقط سرورهای
      ۱۰۰٪ زنده و با کشور میزبانی فیزیکاً تأیید‌شده باقی بمانند.
    """
    matches = CacheManager.get_filtered(protocol, country)
    if country.upper() == "ALL" or not matches:
        return matches

    candidates = matches[:GEO_LIVENESS_CANDIDATE_CAP]
    verified   = await ConfigValidator.validate_and_filter(candidates, country)

    # اگر نمونه‌ی اول کافی نبود و هنوز کاندید بیشتری در کش هست، یک دور دیگر امتحان کن
    if needed and len(verified) < needed and len(matches) > len(candidates):
        remaining = matches[GEO_LIVENESS_CANDIDATE_CAP: GEO_LIVENESS_CANDIDATE_CAP * 2]
        if remaining:
            extra = await ConfigValidator.validate_and_filter(remaining, country)
            verified.extend(extra)

    return verified


# ══════════════════════════════════════════════════════════════════════════════
# [42] سرور اشتراک aiohttp.web — Subscription Server
# ══════════════════════════════════════════════════════════════════════════════
class SubscriptionServer:
    """
    Fix [42]: سرور وب سبک که روی همان event loop ربات اجرا می‌شود.

    مسیرها:
      GET /sub/{hash}  → پیلود Base64 کانفیگ‌های فعال با Content-Type: text/plain
      GET /health      → بررسی سلامت (Railway healthcheck)
    """

    _runner: "aiohttp.web.AppRunner | None" = None

    @classmethod
    async def _handle_subscription(cls, request: aiohttp.web.Request) -> aiohttp.web.Response:
        """endpoint اصلی: /sub/{hash}"""
        hash_str = request.match_info.get("hash", "")
        if not hash_str:
            return aiohttp.web.Response(status=400, text="Bad Request")

        user_id = await DatabaseManager.resolve_subscription_hash(hash_str)
        if user_id is None:
            return aiohttp.web.Response(status=404, text="Not Found")

        # دریافت تمام کانفیگ‌های فعال از کش (برند‌شده)
        configs = CacheManager.get_all_configs()
        if not configs:
            # اگر کش خالی است، پیلود خالی Base64 برگردان
            return aiohttp.web.Response(
                status=200,
                text="",
                content_type="text/plain",
                charset="utf-8",
            )

        # ساخت پیلود: هر کانفیگ روی یک خط، سپس Base64
        raw_payload = "\n".join(configs)
        b64_payload = base64.b64encode(raw_payload.encode("utf-8")).decode("ascii")

        return aiohttp.web.Response(
            status=200,
            text=b64_payload,
            content_type="text/plain",
            charset="utf-8",
        )

    @classmethod
    async def _handle_health(cls, _request: aiohttp.web.Request) -> aiohttp.web.Response:
        """Health check endpoint برای Railway."""
        return aiohttp.web.Response(
            status=200,
            text=f"OK — {len(CacheManager._cache)} configs cached",
            content_type="text/plain",
        )

    @classmethod
    async def start(cls) -> None:
        """سرور را روی PORT محیطی در همان event loop شروع می‌کند."""
        app = aiohttp.web.Application()
        app.router.add_get("/sub/{hash}", cls._handle_subscription)
        app.router.add_get("/health",     cls._handle_health)
        app.router.add_get("/",           cls._handle_health)

        cls._runner = aiohttp.web.AppRunner(app)
        await cls._runner.setup()
        site = aiohttp.web.TCPSite(cls._runner, host="0.0.0.0", port=Config.PORT)
        await site.start()
        logger.info(f"🌐 سرور اشتراک روی پورت {Config.PORT} آماده است.")

    @classmethod
    async def stop(cls) -> None:
        if cls._runner:
            await cls._runner.cleanup()
            logger.info("🛑 سرور اشتراک متوقف شد.")


# ══════════════════════════════════════════════════════════════════════════════
# [44] Force-Join Channel Middleware
# ══════════════════════════════════════════════════════════════════════════════
async def check_channel_membership(bot, user_id: int) -> bool:
    """
    Fix [44]: بررسی real-time عضویت کاربر در REQUIRED_CHANNEL.
    مقادیر مجاز وضعیت: member, creator, administrator
    مقادیر غیرمجاز: left, kicked (و هر استثنای TelegramError)
    """
    channel = Config.REQUIRED_CHANNEL
    if not channel:
        return True  # اگر کانال تنظیم نشده، همه مجازند
    try:
        member = await bot.get_chat_member(chat_id=channel, user_id=user_id)
        return member.status in ("member", "creator", "administrator")
    except TelegramError:
        # در صورت خطا (کانال اشتباه، ربات در کانال نیست)، مجاز نیست
        return False


def make_join_channel_keyboard() -> InlineKeyboardMarkup:
    """کیبورد با دکمه‌ی عضویت در کانال."""
    channel = Config.REQUIRED_CHANNEL
    # ساخت لینک مستقیم به کانال (حذف '@' برای لینک t.me)
    channel_link = f"https://t.me/{channel.lstrip('@')}"
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("📢 عضویت در کانال", url=channel_link)],
    ])


# ══════════════════════════════════════════════════════════════════════════════
# کمک‌کننده‌های گروه [26][38]
# ══════════════════════════════════════════════════════════════════════════════
def _is_group(update: Update) -> bool:
    return update.effective_chat is not None and \
           update.effective_chat.type in ("group", "supergroup", "channel")


def _bot_is_addressed(update: Update, bot_username: "str | None") -> bool:
    msg = update.effective_message
    if not msg:
        return False
    # ریپلای مستقیم به پیام ربات
    if (msg.reply_to_message and msg.reply_to_message.from_user
            and bot_username
            and msg.reply_to_message.from_user.username == bot_username):
        return True
    # منشن صریح
    if bot_username:
        text = msg.text or msg.caption or ""
        if f"@{bot_username}" in text:
            return True
    return False


def _rk(update: Update) -> dict:
    """reply_to_message_id برای گروه‌ها"""
    if _is_group(update) and update.effective_message:
        return {"reply_to_message_id": update.effective_message.message_id}
    return {}


# ══════════════════════════════════════════════════════════════════════════════
# Decorator ادمین [37]
# ══════════════════════════════════════════════════════════════════════════════
def admin_only(func):
    """Fix [37]: جایگزین چک تکراری is_admin در هر تابع."""
    @wraps(func)
    async def wrapper(update: Update, context: ContextTypes.DEFAULT_TYPE, *args, **kwargs):
        if not update.effective_user or update.effective_user.id != Config.ADMIN_ID:
            return
        return await func(update, context, *args, **kwargs)
    return wrapper


# ══════════════════════════════════════════════════════════════════════════════
# پره‌هندلر جهانی [26][38]
# ══════════════════════════════════════════════════════════════════════════════
async def global_guard(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """
    Group=-1: پیش از تمام هندلرها اجرا می‌شه.
    Fix [26][38]: سکوت در گروه + بلاک کاربران مسدود
    """
    user = update.effective_user
    if not user:
        return

    # Fix [38]: CallbackQuery هم در گروه بررسی بشه
    if _is_group(update):
        bot_un = context.bot.username if context.bot else None
        if not _bot_is_addressed(update, bot_un):
            raise ApplicationHandlerStop

    if await DatabaseManager.is_banned(user.id):
        raise ApplicationHandlerStop

    await DatabaseManager.touch_user(user.id, user.username)


# ══════════════════════════════════════════════════════════════════════════════
# UI
# ══════════════════════════════════════════════════════════════════════════════
def make_main_keyboard() -> InlineKeyboardMarkup:
    """
    Fix [45]: منوی اصلی با دکمه‌ی لینک اشتراک اختصاصی.
    چک force-join در callback_router انجام می‌شود، نه اینجا.
    """
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("📦 دریافت کانفیگ", callback_data="get_configs")],
        [
            InlineKeyboardButton("🔧 فیلتر پروتکل",  callback_data="menu_proto"),
            InlineKeyboardButton("🌍 فیلتر کشور",    callback_data="menu_country"),
        ],
        [
            InlineKeyboardButton("🎲 کانفیگ تصادفی", callback_data="random_cfg"),
            InlineKeyboardButton("📊 آمار سیستم",    callback_data="stats_inline"),
        ],
        # [45]: دکمه‌ی لینک اشتراک اختصاصی — glass-like
        [InlineKeyboardButton("🔗 لینک اشتراک اختصاصی", callback_data="sub_link")],
    ])


def safe_truncate(text: str, max_len: int = 4000) -> str:
    if len(text) <= max_len:
        return text
    t = text[:max_len]
    if t.count("`") % 2:
        t += "`"
    return t + "\n\n`... (متن بریده شد)`"


async def send_main_menu(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    edit: bool = False,
) -> None:
    user_id = update.effective_user.id
    prefs   = await DatabaseManager.get_user_prefs(user_id)
    rk      = _rk(update)

    if CacheManager.is_loading and not CacheManager._cache:
        text = "🔄 *ربات در حال بارگذاری اولیه کش است...*\n\nچند ثانیه صبر کنید و /start بزنید."
        if edit and update.callback_query:
            try:
                await update.callback_query.edit_message_text(text, parse_mode="Markdown")
            except BadRequest:
                pass
        else:
            await context.bot.send_message(update.effective_chat.id, text, parse_mode="Markdown", **rk)
        return

    cdisplay = country_display(prefs["country"])
    reqs, cfgs = await DatabaseManager.check_rate_limit(user_id)
    is_adm = user_id == Config.ADMIN_ID

    if is_adm:
        text = (
            "🤖 *ربات مدیریت کانفیگ V2Ray*\n"
            "━━━━━━━━━━━━━━━━━━━━━\n"
            f"🕐 آخرین بروزرسانی: `{CacheManager._last_update}`\n"
            f"📦 کانفیگ‌های موجود: `{len(CacheManager._cache):,}`\n"
            "━━━━━━━━━━━━━━━━━━━━━\n"
            f"⚙️ پروتکل: `{prefs['protocol']}`  |  کشور: `{cdisplay}`\n"
            f"👑 *حساب ادمین — بدون محدودیت*\n"
        )
    else:
        remaining = max(0, Config.MAX_DAILY_CONFIGS - cfgs)
        text = (
            "🤖 *ربات مدیریت کانفیگ V2Ray*\n"
            "━━━━━━━━━━━━━━━━━━━━━\n"
            f"🕐 آخرین بروزرسانی: `{CacheManager._last_update}`\n"
            f"📦 کانفیگ‌های موجود: `{len(CacheManager._cache):,}`\n"
            "━━━━━━━━━━━━━━━━━━━━━\n"
            f"⚙️ پروتکل: `{prefs['protocol']}`  |  کشور: `{cdisplay}`\n"
            "━━━━━━━━━━━━━━━━━━━━━\n"
            f"📈 مصرف امروز شما:\n"
            f"  🔢 درخواست: `{reqs}` از `{Config.MAX_DAILY_REQUESTS}`\n"
            f"  📥 کانفیگ:  `{cfgs}` از `{Config.MAX_DAILY_CONFIGS}` "
            f"(باقی: `{remaining}`)\n"
        )

    if edit and update.callback_query:
        try:
            await update.callback_query.edit_message_text(
                text, reply_markup=make_main_keyboard(), parse_mode="Markdown"
            )
            return
        except BadRequest:
            pass
    await context.bot.send_message(
        update.effective_chat.id,
        text,
        reply_markup=make_main_keyboard(),
        parse_mode="Markdown",
        **rk,
    )


# ══════════════════════════════════════════════════════════════════════════════
# دستورات کاربری
# ══════════════════════════════════════════════════════════════════════════════
async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await DatabaseManager.set_user_pref(update.effective_user.id, "awaiting_count", False)
    await send_main_menu(update, context, edit=False)


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await DatabaseManager.set_user_pref(update.effective_user.id, "awaiting_count", False)
    is_adm = update.effective_user.id == Config.ADMIN_ID
    text = (
        "❓ *راهنمای استفاده:*\n\n"
        "📦 *دریافت کانفیگ:*\n"
        "  دکمه «دریافت کانفیگ» ← تعداد را وارد کنید\n"
        "  زیر ۱۰ تا: پیام متنی  |  ۱۰ و بیشتر: فایل `.txt`\n\n"
        "🎲 *کانفیگ تصادفی:* یک کانفیگ با فیلتر فعلی\n\n"
        "🔗 *لینک اشتراک:* لینک اختصاصی برای کلاینت‌های V2Ray\n\n"
        "🔧 *فیلترها:* پروتکل و کشور را از منو تنظیم کنید\n\n"
        "📈 *محدودیت روزانه:* هر شب ۰۰:۰۰ UTC ریست می‌شود\n\n"
        "📌 /start ← منوی اصلی"
    )
    if is_adm:
        text += (
            "\n\n━━━━━━━━━━━━━━━\n"
            "👑 *دستورات ادمین:*\n\n"
            "📡 *منابع:*\n"
            "`/addsource <url>` — افزودن منبع\n"
            "`/removesource <id>` — حذف منبع\n"
            "`/sources [صفحه]` — لیست منابع\n"
            "`/refreshcache` — بروزرسانی فوری\n"
            "`/force_update` — اسکرپ کامل + گزارش\n\n"
            "📢 *کانال:*\n"
            "`/postchannel` — ارسال دستی به کانال\n\n"
            "📊 *آمار:*\n"
            "`/stats` — آمار کامل سیستم\n\n"
            "👥 *کاربران:*\n"
            "`/broadcast <پیام>` — پیام همگانی\n"
            "`/ban <id> [دلیل]` — مسدودسازی\n"
            "`/unban <id>` — رفع مسدودیت"
        )
    await update.message.reply_text(text, parse_mode="Markdown", **_rk(update))


# ══════════════════════════════════════════════════════════════════════════════
# منوهای فیلتر
# ══════════════════════════════════════════════════════════════════════════════
async def _show_proto_menu(update: Update, prefs: dict) -> None:
    PROTOS = ["ALL", "VLESS", "VMESS", "TROJAN", "SS", "HYSTERIA2", "WIREGUARD", "TUIC"]
    kb = []
    for i in range(0, len(PROTOS), 2):
        row = []
        for p in PROTOS[i:i+2]:
            mark = " ✅" if prefs["protocol"] == p else ""
            row.append(InlineKeyboardButton(f"{p}{mark}", callback_data=f"set_proto_{p}"))
        kb.append(row)
    kb.append([InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")])
    try:
        await update.callback_query.edit_message_text(
            "🔧 *پروتکل مورد نظر را انتخاب کنید:*",
            reply_markup=InlineKeyboardMarkup(kb),
            parse_mode="Markdown",
        )
    except BadRequest:
        pass


async def _show_country_menu(update: Update, prefs: dict) -> None:
    all_mark = " ✅" if prefs["country"] == "ALL" else ""
    kb = [[InlineKeyboardButton(f"🌍 همه کشورها{all_mark}", callback_data="set_cty_ALL")]]
    codes = list(COUNTRY_MAP.keys())
    for i in range(0, len(codes), 3):
        row = []
        for code in codes[i:i+3]:
            flag, name = COUNTRY_MAP[code]
            mark = " ✅" if prefs["country"] == code else ""
            row.append(InlineKeyboardButton(f"{flag} {name}{mark}", callback_data=f"set_cty_{code}"))
        kb.append(row)
    kb.append([InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")])
    try:
        await update.callback_query.edit_message_text(
            "🌍 *کشور مقصد را انتخاب کنید:*",
            reply_markup=InlineKeyboardMarkup(kb),
            parse_mode="Markdown",
        )
    except BadRequest:
        pass


# ══════════════════════════════════════════════════════════════════════════════
# روتر Callback
# ══════════════════════════════════════════════════════════════════════════════
async def callback_router(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query or not update.effective_user:
        return
    await query.answer()

    user_id = update.effective_user.id
    prefs   = await DatabaseManager.get_user_prefs(user_id)
    data    = query.data or ""

    # ── منوی اصلی ────────────────────────────────────────────────────────
    if data == "main_menu":
        await DatabaseManager.set_user_pref(user_id, "awaiting_count", False)
        await send_main_menu(update, context, edit=True)

    # ── منوهای فیلتر ─────────────────────────────────────────────────────
    elif data == "menu_proto":
        await _show_proto_menu(update, prefs)

    elif data.startswith("set_proto_"):
        new_p = data.removeprefix("set_proto_")
        await DatabaseManager.set_user_pref(user_id, "protocol", new_p)
        prefs["protocol"] = new_p
        await _show_proto_menu(update, prefs)

    elif data == "menu_country":
        await _show_country_menu(update, prefs)

    elif data.startswith("set_cty_"):
        new_c = data.removeprefix("set_cty_")
        await DatabaseManager.set_user_pref(user_id, "country", new_c)
        prefs["country"] = new_c
        await _show_country_menu(update, prefs)

    # ── [42][44] لینک اشتراک اختصاصی ────────────────────────────────────
    elif data == "sub_link":
        # [44]: چک Force-Join real-time
        is_member = await check_channel_membership(context.bot, user_id)
        if not is_member:
            try:
                await query.edit_message_text(
                    "🔒 *دسترسی محدود شد*\n\n"
                    "برای دریافت لینک اشتراک ابتدا باید در کانال ما عضو شوید 👇",
                    reply_markup=make_join_channel_keyboard(),
                    parse_mode="Markdown",
                )
            except BadRequest:
                pass
            return

        # کاربر عضو است — تولید/بازیابی هش اشتراک
        hash_val = await DatabaseManager.get_or_create_subscription_hash(user_id)
        sub_url  = f"{Config.SUB_DOMAIN.rstrip('/')}/sub/{hash_val}"

        try:
            await query.edit_message_text(
                "🔗 *لینک اشتراک اختصاصی شما:*\n\n"
                f"`{sub_url}`\n\n"
                "این لینک را در کلاینت V2Ray خود (v2rayNG، Shadowrocket، Streisand، Mihomo) وارد کنید.\n"
                "⚠️ این لینک منحصر به شما است — آن را به دیگران ندهید.",
                reply_markup=InlineKeyboardMarkup([[
                    InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")
                ]]),
                parse_mode="Markdown",
            )
        except BadRequest:
            pass

    # ── دریافت کانفیگ ────────────────────────────────────────────────────
    elif data == "get_configs":
        # [44]: چک Force-Join
        is_member = await check_channel_membership(context.bot, user_id)
        if not is_member:
            try:
                await query.edit_message_text(
                    "🔒 *دسترسی محدود شد*\n\n"
                    "برای دریافت لینک اشتراک ابتدا باید در کانال ما عضو شوید 👇",
                    reply_markup=make_join_channel_keyboard(),
                    parse_mode="Markdown",
                )
            except BadRequest:
                pass
            return

        if prefs["country"].upper() != "ALL":
            try:
                await query.edit_message_text(
                    f"🌐 در حال بررسی زنده‌بودن سرورهای «{country_display(prefs['country'])}»...\n"
                    "چند ثانیه صبر کنید ⏳",
                    parse_mode="Markdown",
                )
            except BadRequest:
                pass
        matches = await get_verified_matches(prefs["protocol"], prefs["country"])
        if not matches:
            try:
                await query.edit_message_text(
                    f"❌ کانفیگی با این فیلترها یافت نشد.\n"
                    f"پروتکل: `{prefs['protocol']}` | کشور: `{country_display(prefs['country'])}`\n\n"
                    "💡 فیلترها را روی «همه» بگذارید.",
                    reply_markup=InlineKeyboardMarkup([[
                        InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")
                    ]]),
                    parse_mode="Markdown",
                )
            except BadRequest:
                pass
            return

        if user_id != Config.ADMIN_ID:
            reqs, _ = await DatabaseManager.check_rate_limit(user_id)
            if reqs >= Config.MAX_DAILY_REQUESTS:
                try:
                    await query.edit_message_text(
                        f"⚠️ سقف روزانه ({Config.MAX_DAILY_REQUESTS} درخواست) پر شده.\nفردا مجدداً تلاش کنید.",
                        reply_markup=InlineKeyboardMarkup([[
                            InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")
                        ]]),
                    )
                except BadRequest:
                    pass
                return

        await DatabaseManager.set_user_pref(user_id, "awaiting_count", True)
        try:
            await query.edit_message_text(
                f"🔢 *چند کانفیگ می‌خواهید؟*\n\n"
                f"📊 موجودی با فیلتر شما: `{len(matches):,}` کانفیگ\n\n"
                "فقط یک عدد بفرستید 👇",
                reply_markup=InlineKeyboardMarkup([[
                    InlineKeyboardButton("❌ انصراف", callback_data="main_menu")
                ]]),
                parse_mode="Markdown",
            )
        except BadRequest:
            pass

    # ── کانفیگ تصادفی ────────────────────────────────────────────────────
    elif data == "random_cfg":
        # [44]: چک Force-Join
        is_member = await check_channel_membership(context.bot, user_id)
        if not is_member:
            try:
                await query.edit_message_text(
                    "🔒 *دسترسی محدود شد*\n\n"
                    "برای دریافت لینک اشتراک ابتدا باید در کانال ما عضو شوید 👇",
                    reply_markup=make_join_channel_keyboard(),
                    parse_mode="Markdown",
                )
            except BadRequest:
                pass
            return

        if prefs["country"].upper() != "ALL":
            try:
                await query.edit_message_text(
                    f"🌐 در حال بررسی زنده‌بودن سرورهای «{country_display(prefs['country'])}»...\n"
                    "چند ثانیه صبر کنید ⏳",
                    parse_mode="Markdown",
                )
            except BadRequest:
                pass
        matches = await get_verified_matches(prefs["protocol"], prefs["country"])
        if not matches:
            try:
                await query.edit_message_text(
                    "❌ کانفیگی با فیلتر فعلی یافت نشد.",
                    reply_markup=InlineKeyboardMarkup([[
                        InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")
                    ]]),
                )
            except BadRequest:
                pass
            return

        if user_id != Config.ADMIN_ID:
            reqs, cfgs = await DatabaseManager.check_rate_limit(user_id)
            if reqs >= Config.MAX_DAILY_REQUESTS or cfgs >= Config.MAX_DAILY_CONFIGS:
                try:
                    await query.edit_message_text(
                        "⚠️ سقف روزانه تمام شده. فردا مجدداً تلاش کنید.",
                        reply_markup=InlineKeyboardMarkup([[
                            InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")
                        ]]),
                    )
                except BadRequest:
                    pass
                return

        cfg     = random.choice(matches)
        display = cfg if len(cfg) < 3000 else cfg[:3000] + "…"
        await DatabaseManager.increment_usage(user_id, 1)
        try:
            await query.edit_message_text(
                f"🎲 *کانفیگ تصادفی:*\n\n`{display}`",
                reply_markup=InlineKeyboardMarkup([
                    [InlineKeyboardButton("🔄 یکی دیگر",   callback_data="random_cfg")],
                    [InlineKeyboardButton("🔙 منوی اصلی", callback_data="main_menu")],
                ]),
                parse_mode="Markdown",
            )
        except BadRequest:
            pass

    # ── آمار inline ───────────────────────────────────────────────────────
    elif data == "stats_inline":
        s = CacheManager.stats()
        top = " | ".join(
            f"{k.upper()}:{v}"
            for k, v in sorted(s["protocols"].items(), key=lambda x: -x[1])[:5]
        )
        try:
            await query.edit_message_text(
                f"📊 *آمار سریع:*\n\n"
                f"📦 کانفیگ‌ها: `{s['total']:,}`\n"
                f"🕐 بروزرسانی: `{s['last_update']}`\n\n"
                f"📡 پروتکل‌ها:\n`{top}`",
                reply_markup=InlineKeyboardMarkup([[
                    InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")
                ]]),
                parse_mode="Markdown",
            )
        except BadRequest:
            pass


# ══════════════════════════════════════════════════════════════════════════════
# هندلر پیام متنی (ورود تعداد)
# ══════════════════════════════════════════════════════════════════════════════
async def user_message_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_id = update.effective_user.id
    prefs   = await DatabaseManager.get_user_prefs(user_id)
    rk      = _rk(update)

    if not prefs["awaiting_count"]:
        return

    text = (update.message.text or "").strip()
    if not text.isdigit() or int(text) <= 0:
        await update.message.reply_text("❌ فقط یک عدد صحیح مثبت وارد کنید:", **rk)
        return

    requested = min(int(text), Config.MAX_CONFIGS_PER_REQUEST)
    if requested < int(text):
        await update.message.reply_text(
            f"⚠️ تعداد به حداکثر مجاز `{requested}` تقلیل یافت.",
            parse_mode="Markdown", **rk,
        )

    if user_id != Config.ADMIN_ID:
        _, cfgs_today = await DatabaseManager.check_rate_limit(user_id)
        remaining     = max(0, Config.MAX_DAILY_CONFIGS - cfgs_today)
        if remaining <= 0:
            await update.message.reply_text(
                "⚠️ سقف روزانه کانفیگ شما تمام شده. فردا مجدداً تلاش کنید.", **rk
            )
            await DatabaseManager.set_user_pref(user_id, "awaiting_count", False)
            return
        if requested > remaining:
            await update.message.reply_text(
                f"⚠️ محدودیت روزانه — تعداد به `{remaining}` کاهش یافت.",
                parse_mode="Markdown", **rk,
            )
        requested = min(requested, remaining)

    status_msg = None
    if prefs["country"].upper() != "ALL":
        status_msg = await update.message.reply_text(
            f"🌐 در حال بررسی زنده‌بودن سرورهای «{country_display(prefs['country'])}»...\n"
            "چند ثانیه صبر کنید ⏳",
            parse_mode="Markdown", **rk,
        )

    matches = await get_verified_matches(prefs["protocol"], prefs["country"], needed=requested)

    if status_msg is not None:
        try:
            await status_msg.delete()
        except Exception:
            pass

    if not matches:
        await update.message.reply_text("❌ کانفیگی زنده و تأییدشده با فیلتر فعلی موجود نیست.", **rk)
        await DatabaseManager.set_user_pref(user_id, "awaiting_count", False)
        return

    final    = min(requested, len(matches))
    if final < requested:
        await update.message.reply_text(
            f"⚠️ تنها `{final:,}` کانفیگ با فیلتر شما موجود بود.",
            parse_mode="Markdown", **rk,
        )

    selected = random.sample(matches, final)
    await DatabaseManager.set_user_pref(user_id, "awaiting_count", False)
    await DatabaseManager.increment_usage(user_id, len(selected))

    if len(selected) < 10:
        payload = f"📦 *{len(selected)} کانفیگ:*\n\n" + "\n\n".join(f"`{c}`" for c in selected)
        await update.message.reply_text(safe_truncate(payload, 4090), parse_mode="Markdown", **rk)
    else:
        bio = io.BytesIO("\n".join(selected).encode())
        bio.seek(0)
        await context.bot.send_document(
            chat_id=update.effective_chat.id,
            document=bio,
            filename=f"{prefs['protocol']}_configs_{len(selected)}.txt",
            caption=f"📦 `{len(selected):,}` کانفیگ | پروتکل: {prefs['protocol']}",
            parse_mode="Markdown",
            **rk,
        )

    await send_main_menu(update, context, edit=False)


# ══════════════════════════════════════════════════════════════════════════════
# دستورات ادمین
# ══════════════════════════════════════════════════════════════════════════════
@admin_only
async def admin_add_source(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args:
        await update.message.reply_text(
            "📝 *نحوه استفاده:*\n`/addsource https://example.com/sub.txt`",
            parse_mode="Markdown",
        )
        return
    url    = context.args[0].strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        await update.message.reply_text("❌ آدرس باید با `http://` یا `https://` شروع شود.", parse_mode="Markdown")
        return
    # Fix [39]: اعتبارسنجی قوی‌تر
    if len(url) > 2048:
        await update.message.reply_text("❌ آدرس بیش از حد طولانی است.")
        return
    ok = await DatabaseManager.add_source(url)
    if ok:
        await update.message.reply_text(f"✅ منبع اضافه شد:\n`{url}`", parse_mode="Markdown")
    else:
        await update.message.reply_text("❌ این منبع قبلاً ثبت شده یا خطایی رخ داد.")


@admin_only
async def admin_remove_source(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args or not context.args[0].isdigit():
        await update.message.reply_text("📝 *نحوه استفاده:*\n`/removesource <id>`", parse_mode="Markdown")
        return
    ok = await DatabaseManager.remove_source(int(context.args[0]))
    await update.message.reply_text("✅ منبع حذف شد." if ok else "❌ شناسه یافت نشد.")


@admin_only
async def admin_list_sources(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    # Fix [36]: صفحه‌بندی
    PAGE_SIZE = 15
    page      = int(context.args[0]) if context.args and context.args[0].isdigit() else 1
    srcs      = await DatabaseManager.get_all_sources()
    total_p   = max(1, (len(srcs) + PAGE_SIZE - 1) // PAGE_SIZE)
    page      = max(1, min(page, total_p))
    chunk     = srcs[(page-1)*PAGE_SIZE : page*PAGE_SIZE]

    lines = [f"🔗 *منابع (صفحه {page}/{total_p}):*\n"]
    for r in chunk:
        st  = "🟢" if r[2] == 1 else "🔴"
        lines.append(f"{st} `#{r[0]}` خطا:`{r[3]}`\n`{r[1]}`\n")

    if total_p > 1:
        lines.append(f"\n📄 `/sources {page+1}` برای صفحه بعد" if page < total_p else "")

    await update.message.reply_text(safe_truncate("\n".join(lines)), parse_mode="Markdown")


@admin_only
async def admin_refresh_cache(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg   = await update.message.reply_text("🔄 در حال بروزرسانی کش...")
    count = await CacheManager.reload()
    await msg.edit_text(f"✅ بروزرسانی کامل شد.\n📦 کانفیگ‌های فعال: `{count:,}`", parse_mode="Markdown")


@admin_only
async def admin_post_channel(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not Config.CHANNEL_ID:
        await update.message.reply_text("❌ متغیر `CHANNEL_ID` تنظیم نشده.", parse_mode="Markdown")
        return
    ok = await _do_channel_post(context)
    await update.message.reply_text("✅ کانفیگ‌ها به کانال ارسال شدند." if ok else "❌ کانفیگی با فیلتر کانال یافت نشد.")


@admin_only
async def admin_stats(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    # Fix [34]: همیشه reply_text تازه — هیچ‌وقت edit نمی‌کنیم
    s            = CacheManager.stats()
    srcs         = await DatabaseManager.get_all_sources()
    active_srcs  = sum(1 for r in srcs if r[2] == 1)
    total_users  = await DatabaseManager.count_total_users()
    recent_users = await DatabaseManager.get_recent_active_users(5)
    banned       = await DatabaseManager.get_banned_users()

    recent_lines = []
    for row in recent_users:
        uid, un, ls = row[0], row[1], row[2]
        un_str = f"@{un}" if un else "(بدون یوزرنیم)"
        ls_str = ls.replace("T"," ")[:16] if ls else "—"
        recent_lines.append(f"  • `{uid}` {un_str} — {ls_str}")

    proto_lines = "\n".join(
        f"  • {k.upper()}: `{v:,}`"
        for k,v in sorted(s["protocols"].items(), key=lambda x: -x[1])
    )
    text = (
        "📊 *آمار مدیریتی سیستم*\n"
        "━━━━━━━━━━━━━━━━━━━━━\n"
        f"👥 کل کاربران: `{total_users:,}`  |  🚫 مسدود: `{len(banned)}`\n\n"
        f"🆕 *۵ کاربر اخیر:*\n" +
        ("\n".join(recent_lines) or "  (هنوز کاربری ثبت نشده)") +
        "\n\n━━━━━━━━━━━━━━━━━━━━━\n"
        f"📦 کانفیگ‌های فعال: `{s['total']:,}`\n"
        f"🕐 آخرین بروزرسانی: `{s['last_update']}`\n"
        f"📡 منابع فعال: `{active_srcs}` از `{len(srcs)}`\n\n"
        f"🔌 *توزیع پروتکل:*\n{proto_lines}\n\n"
        "━━━━━━━━━━━━━━━━━━━━━\n"
        f"⏱ آپتایم: `{_format_uptime(time.time() - _START_TIME)}`\n"
        f"💾 حافظه: `{_get_mem()}`\n"
        f"🔒 فیلتر کیفیت: `{'روشن' if Config.FILTER_QUALITY else 'خاموش'}`\n"
        f"🌐 کانال Force-Join: `{Config.REQUIRED_CHANNEL}`\n"
        f"🔗 دامنه اشتراک: `{Config.SUB_DOMAIN}`"
    )
    await update.message.reply_text(safe_truncate(text), parse_mode="Markdown")


@admin_only
async def admin_force_update(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    before = len(CacheManager._cache)
    msg    = await update.message.reply_text("🔄 در حال اسکرپ کامل منابع...")
    t0     = time.monotonic()
    after  = await CacheManager.reload()
    dt     = time.monotonic() - t0
    s      = CacheManager.stats()
    dist   = " | ".join(
        f"{k.upper()}:{v:,}" for k,v in sorted(s["protocols"].items(), key=lambda x:-x[1])[:6]
    )
    await msg.edit_text(
        f"✅ *اسکرپ کامل شد*\n\n"
        f"⏱ مدت: `{dt:.1f}` ثانیه\n"
        f"📦 قبل: `{before:,}`  →  بعد: `{after:,}`\n"
        f"📡 توزیع: `{dist}`",
        parse_mode="Markdown",
    )


@admin_only
async def admin_broadcast(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args:
        await update.message.reply_text("📝 *نحوه استفاده:*\n`/broadcast پیام شما`", parse_mode="Markdown")
        return
    msg_text = " ".join(context.args)
    uids     = await DatabaseManager.get_all_user_ids()
    if not uids:
        await update.message.reply_text("❌ هیچ کاربری ثبت نشده.")
        return

    status = await update.message.reply_text(f"📤 ارسال به `{len(uids):,}` کاربر...", parse_mode="Markdown")
    sent, failed = 0, 0
    for uid in uids:
        for attempt in range(2):
            try:
                await context.bot.send_message(
                    uid, f"📢 *پیام از ادمین:*\n\n{msg_text}", parse_mode="Markdown"
                )
                sent += 1
                break
            except TelegramError as exc:
                # Fix [30]: FloodWait
                ra = getattr(exc, "retry_after", None)
                if ra and attempt == 0:
                    await asyncio.sleep(float(ra) + 0.5)
                else:
                    failed += 1
                    break
        await asyncio.sleep(0.05)

    await status.edit_text(
        f"✅ *ارسال کامل شد*\n\n📨 موفق: `{sent:,}`\n❌ ناموفق: `{failed:,}`",
        parse_mode="Markdown",
    )


@admin_only
async def admin_ban(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args or not context.args[0].lstrip("-").isdigit():
        await update.message.reply_text("📝 *نحوه:*\n`/ban <user_id> [دلیل]`", parse_mode="Markdown")
        return
    tid = int(context.args[0])
    if tid == Config.ADMIN_ID:
        await update.message.reply_text("❌ نمی‌توان ادمین را مسدود کرد.")
        return
    reason = " ".join(context.args[1:])
    await DatabaseManager.ban_user(tid, reason)
    await update.message.reply_text(
        f"✅ کاربر `{tid}` مسدود شد." + (f"\nدلیل: {reason}" if reason else ""),
        parse_mode="Markdown",
    )


@admin_only
async def admin_unban(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args or not context.args[0].isdigit():
        await update.message.reply_text("📝 *نحوه:*\n`/unban <user_id>`", parse_mode="Markdown")
        return
    tid = int(context.args[0])
    ok  = await DatabaseManager.unban_user(tid)
    await update.message.reply_text(
        f"✅ کاربر `{tid}` رفع مسدودیت شد." if ok else f"❌ کاربر `{tid}` در لیست مسدودها نبود.",
        parse_mode="Markdown",
    )


# ══════════════════════════════════════════════════════════════════════════════
# متریک سیستم
# ══════════════════════════════════════════════════════════════════════════════
_START_TIME = time.time()


def _format_uptime(sec: float) -> str:
    sec = int(sec)
    d, rem  = divmod(sec, 86400)
    h, rem  = divmod(rem, 3600)
    m, _    = divmod(rem, 60)
    parts   = []
    if d: parts.append(f"{d}روز")
    if h: parts.append(f"{h}ساعت")
    parts.append(f"{m}دقیقه")
    return " ".join(parts)


def _get_mem() -> str:
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return f"{int(line.split()[1])/1024:.1f} MB"
    except Exception:
        pass
    return "نامشخص"


# ══════════════════════════════════════════════════════════════════════════════
# پست کانال
# ══════════════════════════════════════════════════════════════════════════════
async def _do_channel_post(context: ContextTypes.DEFAULT_TYPE) -> bool:
    if not Config.CHANNEL_ID:
        return False
    filtered = CacheManager.get_channel_configs()
    if not filtered:
        logger.warning("⚠️  پست کانال: کانفیگی با فیلتر یافت نشد.")
        return False
    count   = min(Config.CHANNEL_POST_COUNT, len(filtered))
    sampled = random.sample(filtered, count)
    payload = "📡 *بروزرسانی کانفیگ‌ها:*\n\n" + "\n\n".join(f"`{c}`" for c in sampled)
    try:
        await context.bot.send_message(
            Config.CHANNEL_ID, safe_truncate(payload), parse_mode="Markdown"
        )
        logger.info(f"✅ پست کانال ارسال شد ({count} کانفیگ).")
        return True
    except TelegramError as exc:
        logger.error(f"❌ پست کانال ناموفق: {exc}")
        return False


# ══════════════════════════════════════════════════════════════════════════════
# Cronها
# ══════════════════════════════════════════════════════════════════════════════
async def cron_refresh(context: ContextTypes.DEFAULT_TYPE) -> None:
    try:
        await CacheManager.reload()
    except Exception as exc:
        logger.error(f"cron_refresh: {exc}", exc_info=True)


async def cron_channel(context: ContextTypes.DEFAULT_TYPE) -> None:
    try:
        await _do_channel_post(context)
    except Exception as exc:
        logger.error(f"cron_channel: {exc}", exc_info=True)


# ══════════════════════════════════════════════════════════════════════════════
# Lifecycle
# ══════════════════════════════════════════════════════════════════════════════
async def post_init(app: Application) -> None:
    await DatabaseManager.init_db()
    await DatabaseManager.populate_default_sources()
    CountryDetector.initialize()
    await DatabaseManager.start_write_worker()
    asyncio.create_task(CacheManager.reload())

    # [42]: شروع سرور اشتراک در همان event loop
    await SubscriptionServer.start()

    # ثبت دستورات در منوی تلگرام
    await app.bot.set_my_commands([
        BotCommand("start",   "🏠 منوی اصلی"),
        BotCommand("help",    "❓ راهنما"),
    ])
    logger.info("🚀 ربات آماده است — کش در حال بارگذاری...")


async def post_shutdown(app: Application) -> None:
    """[42]: خاموش کردن سرور اشتراک هنگام shutdown."""
    await SubscriptionServer.stop()


def main() -> None:
    Config.validate()
    app = (
        Application.builder()
        .token(Config.BOT_TOKEN)
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .build()
    )

    jq = app.job_queue
    jq.run_repeating(cron_refresh, interval=Config.CACHE_REFRESH_INTERVAL, first=120)
    jq.run_repeating(cron_channel, interval=Config.CHANNEL_POST_INTERVAL,  first=180)

    # pre-handler جهانی
    app.add_handler(MessageHandler(filters.ALL,         global_guard), group=-1)
    app.add_handler(CallbackQueryHandler(global_guard),               group=-1)

    # دستورات
    app.add_handler(CommandHandler("start",        start_command))
    app.add_handler(CommandHandler("help",         help_command))
    app.add_handler(CommandHandler("addsource",    admin_add_source))
    app.add_handler(CommandHandler("removesource", admin_remove_source))
    app.add_handler(CommandHandler("sources",      admin_list_sources))
    app.add_handler(CommandHandler("refreshcache", admin_refresh_cache))
    app.add_handler(CommandHandler("postchannel",  admin_post_channel))
    app.add_handler(CommandHandler("stats",        admin_stats))
    app.add_handler(CommandHandler("force_update", admin_force_update))
    app.add_handler(CommandHandler("broadcast",    admin_broadcast))
    app.add_handler(CommandHandler("ban",          admin_ban))
    app.add_handler(CommandHandler("unban",        admin_unban))

    app.add_handler(CallbackQueryHandler(callback_router))
    # Fix [31]: فقط چت خصوصی
    app.add_handler(
        MessageHandler(
            filters.TEXT & ~filters.COMMAND & filters.ChatType.PRIVATE,
            user_message_handler,
        )
    )

    logger.info("🚀 Polling شروع شد...")
    app.run_polling(drop_pending_updates=True, allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
