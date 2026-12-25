"""CodeArts plugin configuration."""

from __future__ import annotations

from pydantic import BaseModel, Field


class CodeArtsConfig(BaseModel):
    snap_base_url: str = "https://snap-access.cn-north-4.myhuaweicloud.com"
    opengw_base_url: str = "https://opengw.developer.huaweicloud.com"
    oauth_portal_url: str = "https://codearts.huaweicloud.com/portal"
    oauth_sts_url: str = "https://sts.cn-north-4.myhuaweicloud.com/v1/oauth2/tokens"
    oauth_client_id: str = "CodeArts_Tui"
    oauth_locale: str = "zh-cn"
    x_language: str = "zh-cn"
    scheduler_enabled: bool = True
    checkin_cron: str = "0 8 * * *"
    timezone: str = "Asia/Shanghai"
    campaign_type: str = "DAILY_CLAIM"
    checkin_claim_all: bool = False
    account_concurrency_default: int = Field(default=0, ge=0)
