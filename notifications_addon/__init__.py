"""Notifications addon.

Polls :func:`check_for_event` once per hour and, when it reports an
event, posts the contents of ``notification.md`` to the channel named
by the ``PIXI_NOTIFICIATIONS_CHANNEL`` environment variable.

The event is an Internet shutdown in Iran. Two independent checks are
used, and either one flags an event:

1. Traffic anomalies: Cloudflare Radar reports an anomaly for a
   location over the last 24 hours when its traffic drops sharply
   relative to the control period.
2. Traffic delta: NetFlows time series over two days is averaged per
   day and compared in Python: today's average versus yesterday's. A
   drop of more than 80% means a connection loss of that magnitude.
"""

import asyncio
import logging
import os
from collections import defaultdict
from pathlib import Path

from pixi.apis.http import get_http_client_provider

HTTPClient = get_http_client_provider()

NOTIFICATION_CHANNEL_ENV = "PIXI_NOTIFICIATIONS_CHANNEL"
CLOUDFLARE_API_TOKEN_ENV = "CLOUDFLARE_API_TOKEN"
MESSAGE_FILE = Path(__file__).parent / "notification.md"

IRAN_LOCATION_CODE = "IR"
TRAFFIC_LOSS_THRESHOLD_PERCENT = 80


async def _check_anomalies(logger: logging.Logger) -> bool:
    """Check the traffic-anomalies API for an event in Iran.

    Fetch traffic anomalies for Iran over the last 24 hours.

    Cloudflare Radar returns anomalies for a location when its
    traffic drops relative to the control period (the equivalent
    previous period, shifted so it keeps the same weekday alignment).
    """
    token = os.getenv(CLOUDFLARE_API_TOKEN_ENV)
    if not token:
        logger.warning(
            f"Environment variable {CLOUDFLARE_API_TOKEN_ENV} is not set, "
            "skipping Cloudflare check."
        )
        return False

    base_url = "https://api.cloudflare.com/client/v4"
    async with HTTPClient(base_url) as client:
        # dateRange=1dcontrol compares the last 24 hours against the
        # previous equivalent period; Cloudflare flags anomalies for
        # large drops in traffic.
        async with client.get(
            "/radar/traffic_anomalies",
            params={
                "location": IRAN_LOCATION_CODE,
                "dateRange": "1dcontrol",
                "dataSource": "HTTP",
            },
            headers={"Authorization": f"Bearer {token}"},
        ) as response:
            if response.status // 100 != 2:
                text = await response.text()
                logger.warning(
                    f"Cloudflare request failed with status "
                    f"{response.status}: {text}"
                )
                return False
            data = await response.json()
    anomalies = data.get("result", {}).get("trafficAnomalies", [])
    if not anomalies:
        logger.debug("No traffic anomalies reported for Iran in the last 24 hours.")
        return False
    # An anomaly for the location itself is the signal of a shutdown.
    return any(
        (anomaly.get("locationDetails") or {}).get("code") == IRAN_LOCATION_CODE
        for anomaly in anomalies
    )


async def _check_traffic_delta(logger: logging.Logger) -> bool:
    """Check NetFlows traffic delta for Iran over the last 24 hours.

    Requests a single 2-day MIN0_MAX series (``dateRange=2d``,
    ``aggInterval=1h``, ``product=HTTP``). Then analyzes the series
    in Python: for each hour of the most recent day, compare its
    value with the same hour of the previous day and compute the
    ratio. An exponential moving average (smoothing 0.8) is kept
    over these hourly ratios; a drop below ``-TRAFFIC_LOSS_THRESHOLD_PERCENT``
    percent (ratio < 0.2) means a connection loss of that magnitude.
    """
    token = os.getenv(CLOUDFLARE_API_TOKEN_ENV)
    if not token:
        logger.warning(
            f"Environment variable {CLOUDFLARE_API_TOKEN_ENV} is not set, "
            "skipping traffic delta check."
        )
        return False
    base_url = "https://api.cloudflare.com/client/v4"
    async with HTTPClient(base_url) as client:
        # dateRange="2d" returns a single MIN0_MAX series over the last
        # two days. Pairing hours of the same time of day then lets us
        # compare today against yesterday hour by hour.
        async with client.get(
            "/radar/netflows/timeseries",
            params={
                "location": IRAN_LOCATION_CODE,
                "product": "HTTP",
                "dateRange": "2d",
                "aggInterval": "1h",
                "normalization": "MIN0_MAX",
            },
            headers={"Authorization": f"Bearer {token}"},
        ) as response:
            if response.status // 100 != 2:
                text = await response.text()
                logger.warning(
                    f"NetFlows request failed with status "
                    f"{response.status}: {text}"
                )
                return False
            data = await response.json()
    series = data.get("result", {}).get("serie_0") or {}
    values_by_day = defaultdict(dict)
    for timestamp, value in zip(series.get("timestamps", []), series.get("values", [])):
        # Key by hour-of-day so today's 14:00 pairs with yesterday's 14:00.
        values_by_day[timestamp[:10]][timestamp[11:13]] = float(value)
    if len(values_by_day) < 2:
        logger.debug("Fewer than two days of NetFlows values reported for Iran.")
        return False
    dates = sorted(values_by_day)
    ema_value = None
    ema_smoothing = 0.8
    for hour, today_value in values_by_day[dates[-1]].items():
        yesterday_value = values_by_day[dates[-2]].get(hour)
        if yesterday_value:
            change_value = today_value / yesterday_value
            if ema_value is None:
                ema_value = change_value
            else:
                ema_value = ema_value * ema_smoothing + change_value * (1-ema_smoothing)
    if ema_value is None:
        logger.debug("No overlapping hours between today and yesterday.")
        return False
    logger.debug(f"Traffic delta for Iran: {(ema_value - 1)*100:+.2f}%")
    return ema_value < (1 - TRAFFIC_LOSS_THRESHOLD_PERCENT / 100)


async def check_for_event(logger: logging.Logger) -> bool:
    """Whether an Internet shutdown in Iran should be notified about.

    Returns True if either of the two checks (traffic anomalies or
    traffic delta) flags a connection loss of more than
    ``TRAFFIC_LOSS_THRESHOLD_PERCENT`` percent in Iran.
    """
    if await _check_anomalies(logger):
        logger.info("Event detected by traffic anomalies check.")
        return True
    if await _check_traffic_delta(logger):
        logger.info("Event detected by traffic delta check.")
        return True
    logger.debug("No event detected for Iran in the last 24 hours.")
    return False


def _get_channel_id(logger: logging.Logger) -> int | None:
    """Read and parse the target channel ID from the environment."""
    raw = os.getenv(NOTIFICATION_CHANNEL_ENV)
    if not raw:
        logger.warning(
            f"Environment variable {NOTIFICATION_CHANNEL_ENV} is not set, "
            "skipping notifications."
        )
        return None
    try:
        return int(raw)
    except ValueError:
        logger.warning(
            f"Environment variable {NOTIFICATION_CHANNEL_ENV}={raw!r} "
            "is not a valid integer, skipping notifications."
        )
        return None


def _read_notification_message(logger: logging.Logger) -> str | None:
    """Read the notification text from the markdown file."""
    if not MESSAGE_FILE.exists():
        logger.warning(f"Notification file {MESSAGE_FILE} does not exist.")
        return None
    try:
        return MESSAGE_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        logger.exception(f"Failed to read notification file {MESSAGE_FILE}")
        return None


async def _notification_loop(bot, logger: logging.Logger) -> None:
    """Run :func:`check_for_event` hourly and send a message when it fires."""
    notice_sent = False
    sleep_time = 3600*24
    while True:
        if notice_sent:
            await asyncio.sleep(sleep_time)
            sleep_time *= 2
        try:
            if await check_for_event(logger):
                channel_id = _get_channel_id(logger)
                if channel_id is not None:
                    discord_bot = bot.platform_provider.bot
                    channel = discord_bot.get_channel(channel_id) or await (
                        discord_bot.fetch_channel(channel_id)
                    )
                    message = _read_notification_message(logger)
                    if channel and message:
                        await channel.send(message)
                        notice_sent = True
                else:
                    logger.error("Event detected, but channel ID is not set")
        except Exception:
            logger.exception("Error in notification loop")
        await asyncio.sleep(3600)


def register(bot, logger: logging.Logger) -> None:
    """Register the hourly notification task with the bot."""
    logger.info("Registering notifications addon")

    async def start_notifications() -> None:
        asyncio.create_task(_notification_loop(bot, logger), name="notifications")

    bot.register_post_startup_hook(start_notifications)
