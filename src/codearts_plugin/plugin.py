"""CodeArts ProviderPlugin implementation (Huawei Cloud China)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets
import socket
import time
import uuid
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from kanadroute_sdk import (
    AccountActionSpec,
    AccountContext,
    ActionResult,
    AuthFlowPollResult,
    AuthFlowSession,
    AuthFlowSpec,
    BuiltinColumnSpec,
    BuiltinPagePayload,
    BuiltinPageSpec,
    BuiltinStatSpec,
    CanonicalChatRequest,
    DetailSection,
    ExportedCredentialFile,
    FieldHint,
    HttpClientProfile,
    ImportedAccountBundle,
    JournalCorruptError,
    ModelDescriptor,
    PluginManifest,
    PluginUISchema,
    PreparedRequest,
    ProviderPlugin,
    QuotaBucket,
    QuotaSnapshot,
    RefreshOutcome,
    RefreshPolicy,
    ScheduledJobSpec,
    SettingsSectionSpec,
    StreamEvent,
    StreamEventKind,
    UpstreamError,
    UpstreamErrorKind,
    UsageData,
)
from pydantic import BaseModel

from .config import CodeArtsConfig
from .signing import build_dpop_proof, generate_p256_jwk_pair, generate_pkce_pair, sign_request

_MAX_COMPLETION_MODELS = re.compile(r"^(o1|o3|o4|gpt-5|gpt-6)([.-]|$)", re.IGNORECASE)
_INFERHUB_ERR_RE = re.compile(r"InferHub\.[0-9]+\.([0-9]{3})")
_CLAMP_65536_MODELS = {"deepseek-v4.1-flash", "deepseek-v4.1-flash-1017"}
_CLAIMED_STATUSES = {"CLAIMED", "ALREADY_CLAIMED", "RECEIVED", "COMPLETED", "DONE"}


def is_session_limit_message(text: str) -> bool:
    return "并发会话数" in text and "上限" in text


def _strip_prefix(model_id: str) -> str:
    raw = (model_id or "").strip()
    return raw[9:] if raw.lower().startswith("codearts/") else raw


def _custom_alias(name: str) -> str:
    return f"custom_{hashlib.sha256(name.encode('utf-8')).hexdigest()[:12]}"


def _bridge_custom_tools(payload: dict[str, Any]) -> dict[str, str]:
    """Translate OpenAI `type: 'custom'` tools into function wrappers; returns `{alias: orig_name}`."""
    aliases: dict[str, str] = {}
    tools = payload.get("tools")
    if isinstance(tools, list):
        new_tools = []
        for t in tools:
            if isinstance(t, dict) and t.get("type") == "custom":
                orig = str(t.get("name") or "")
                if orig:
                    alias = _custom_alias(orig)
                    aliases[alias] = orig
                    fmt = t.get("format") or {}
                    desc = str(t.get("description") or "")
                    if isinstance(fmt, dict) and fmt:
                        desc = f"{desc}\nFormat: {json.dumps(fmt, ensure_ascii=False)}".strip()
                    new_tools.append(
                        {
                            "type": "function",
                            "function": {
                                "name": alias,
                                "description": desc,
                                "parameters": {
                                    "type": "object",
                                    "properties": {"input": {"type": "string"}},
                                    "required": ["input"],
                                },
                            },
                        }
                    )
                    continue
            new_tools.append(t)
        if new_tools:
            payload["tools"] = new_tools
        else:
            payload.pop("tools", None)

    if aliases:
        tc = payload.get("tool_choice")
        if isinstance(tc, dict) and tc.get("type") == "custom":
            name = str(tc.get("name") or "")
            alias = _custom_alias(name)
            if alias in aliases:
                payload["tool_choice"] = {"type": "function", "function": {"name": alias}}
        for m in payload.get("messages") or []:
            if not isinstance(m, dict) or not isinstance(m.get("tool_calls"), list):
                continue
            remapped = []
            for call in m["tool_calls"]:
                if isinstance(call, dict) and call.get("type") == "custom":
                    cust = call.get("custom") or {}
                    orig = str(cust.get("name") or "")
                    alias = _custom_alias(orig)
                    aliases.setdefault(alias, orig)
                    remapped.append(
                        {
                            "id": call.get("id", ""),
                            "type": "function",
                            "function": {
                                "name": alias,
                                "arguments": json.dumps({"input": str(cust.get("input", ""))}),
                            },
                        }
                    )
                else:
                    remapped.append(call)
            m["tool_calls"] = remapped
    return aliases


def _credentials_for(account: AccountContext) -> tuple[str, str, str | None, str | None]:
    sec = account.secrets
    ak = str(sec.get("ak") or sec.get("access_key_id") or "")
    sk = str(sec.get("sk") or sec.get("secret_access_key") or "")
    st = str(sec.get("security_token") or "") or None
    proj = str(sec.get("project_id") or "") or None
    return ak, sk, st, proj


def _extract_quota(data: dict[str, Any]) -> QuotaSnapshot:
    pkg = data.get("package") if isinstance(data.get("package"), dict) else data
    is_credit = pkg.get("is_credit_package") is True

    def _num(val: Any) -> float | None:
        if isinstance(val, bool) or val is None:
            return None
        try:
            f = float(val)
        except Exception:
            return None
        if f < 0 or f == -1:
            return None
        return f

    if is_credit:
        metrics = pkg.get("usageTotalPackageCredit") or pkg
        tot = _num(metrics.get("package_credit_amount"))
        used = _num(metrics.get("package_credit_used"))
        rem = _num(metrics.get("package_credit_remain"))
        exp = _num(metrics.get("package_credit_expiring_amount"))
        return QuotaSnapshot(
            total_remaining=rem,
            total_used=used,
            hard_limit=tot,
            unit="credits",
            exceeded=(rem is not None and rem <= 0),
            plan="Credit Package",
            buckets=[
                QuotaBucket(key="credits", label="Credit 额度包", total=tot, used=used, remaining=rem, expiring=exp, unit="credits")
            ],
            raw=data,
        )
    metrics = pkg.get("usageTokenChatMessages") or pkg
    tot = _num(metrics.get("package_token_amount"))
    used = _num(metrics.get("usage_token_num"))
    rem = (tot - used) if (tot is not None and used is not None and tot >= used) else None
    return QuotaSnapshot(
        total_remaining=rem,
        total_used=used,
        hard_limit=tot,
        unit="tokens",
        exceeded=(rem is not None and rem <= 0),
        plan="Token Package",
        buckets=[QuotaBucket(key="tokens", label="Token 额度包", total=tot, used=used, remaining=rem, unit="tokens")],
        raw=data,
    )


class CodeArtsPlugin(ProviderPlugin):
    """Huawei Cloud China CodeArts Agent plugin."""

    def __init__(self, manifest: PluginManifest) -> None:
        super().__init__(manifest)
        self._login_sessions: dict[str, dict[str, Any]] = {}

    def get_config_model(self) -> type[BaseModel]:
        return CodeArtsConfig

    def get_http_profile(self) -> HttpClientProfile:
        return HttpClientProfile(http2=True, connect_timeout=15.0, read_timeout=300.0, write_timeout=60.0)

    def get_refresh_policy(self) -> RefreshPolicy:
        return RefreshPolicy(single_attempt=False, skew_seconds=600)

    def get_account_concurrency_default(self) -> int:
        cfg = self.ctx.get_config() if self.ctx else CodeArtsConfig()
        return int(getattr(cfg, "account_concurrency_default", 0))

    def get_ui_schema(self) -> PluginUISchema:
        return PluginUISchema(
            auth_flows=[
                AuthFlowSpec(
                    id="oauth",
                    label="官方 OAuth (PKCE + DPoP)",
                    description="生成华为云码道授权链接，支持手动粘贴回调 URL（适用于无头/Docker 部署）",
                    kind="loopback_callback",
                    supports_manual_callback=True,
                    supports_reauth=True,
                    regions=["cn"],
                ),
                AuthFlowSpec(
                    id="aksk",
                    label="AK / SK 永久凭证",
                    description="使用华为云 IAM AK/SK 创建账号",
                    kind="form",
                    regions=["cn"],
                    fields=[
                        FieldHint(name="alias", label="备注名称", placeholder="我的码道账号"),
                        FieldHint(name="ak", label="Access Key (AK)", input_type="password", required=True),
                        FieldHint(name="sk", label="Secret Key (SK)", input_type="password", required=True),
                        FieldHint(name="security_token", label="STS Security Token (可选)", input_type="password"),
                        FieldHint(name="project_id", label="Project ID (可选)", input_type="text"),
                    ],
                ),
            ],
            import_formats=[
                AuthFlowSpec(id="codearts_json", label="批量导入 Auth JSON", kind="file_upload", accept=".json")
            ],
            supports_export=True,
            account_actions=[
                AccountActionSpec(id="probe", label="探测额度", supports_single=True, supports_batch=True, icon="activity"),
                AccountActionSpec(id="checkin", label="二阶段签到", supports_single=True, supports_batch=True, icon="calendar-check"),
                AccountActionSpec(id="benefit_claim", label="领取限时权益", supports_single=True, supports_batch=True, icon="gift"),
            ],
            settings_sections=[
                SettingsSectionSpec(
                    id="general",
                    title="服务与签到",
                    fields=[
                        FieldHint(name="snap_base_url", label="Snap Base URL", input_type="text"),
                        FieldHint(name="opengw_base_url", label="OpenGW Base URL", input_type="text"),
                        FieldHint(name="x_language", label="X-Language", input_type="text"),
                        FieldHint(name="scheduler_enabled", label="启用自动签到", input_type="boolean"),
                        FieldHint(name="checkin_cron", label="签到 Cron", input_type="cron"),
                        FieldHint(name="checkin_claim_all", label="领取全部可领活动", input_type="boolean"),
                        FieldHint(name="account_concurrency_default", label="默认单账号并发上限 (0=不限)", input_type="number"),
                    ],
                )
            ],
            builtin_pages=[
                BuiltinPageSpec(
                    id="accounts",
                    label="CodeArts 账号",
                    title="华为云码道 (CodeArts) 账号工作台",
                    description="管理 PKCE+DPoP OAuth 与 AK/SK 凭证、单号并发限制、二阶段签到与限时权益领取",
                    icon="code",
                    kind="accounts",
                    show_in_sidebar=True,
                    sidebar_order=30,
                    show_health_card=True,
                    show_region_filter=False,
                    show_jobs_card=True,
                    columns=[
                        BuiltinColumnSpec(key="kind", label="凭证类型", format="badge"),
                        BuiltinColumnSpec(key="external_uid", label="用户标识", format="mono"),
                        BuiltinColumnSpec(key="credits_remaining", label="探测额度", format="number", align="right"),
                        BuiltinColumnSpec(key="last_checkin", label="二阶段签到", format="badge"),
                        BuiltinColumnSpec(key="extras.concurrency_text", label="并发上限", format="mono", align="right"),
                    ],
                    inline_actions=["probe", "checkin", "benefit_claim"],
                    toolbar_actions=["probe", "checkin", "benefit_claim"],
                    banner="支持无头手动粘贴回调 URL、SDK-HMAC-SHA256 签名与 SESSION_LIMIT 并发上限自动退避。",
                )
            ],
        )

    async def get_builtin_page_data(
        self,
        page_id: str,  # noqa: ARG002
        accounts: list[AccountContext],
    ) -> BuiltinPagePayload:
        cfg = self.ctx.get_config() if self.ctx else CodeArtsConfig()
        aksk_cnt = sum(1 for a in accounts if a.kind == "aksk")
        oauth_cnt = len(accounts) - aksk_cnt
        enabled_cnt = sum(1 for a in accounts if a.enabled and not a.reauth_required)
        def_conc = int(getattr(cfg, "account_concurrency_default", 0) or 0)
        auto_chk = bool(getattr(cfg, "scheduler_enabled", True))
        row_extras = {
            a.id: {"concurrency_text": str(a.concurrency_limit) if a.concurrency_limit > 0 else ("默认" if def_conc == 0 else f"默认({def_conc})")}
            for a in accounts
        }
        return BuiltinPagePayload(
            stats=[
                BuiltinStatSpec(id="kinds", label="OAuth / AK-SK 分布", value=f"{oauth_cnt} / {aksk_cnt}", description="PKCE+DPoP 与永久凭证"),
                BuiltinStatSpec(id="enabled", label="可用账号", value=str(enabled_cnt), description="启用且无需重登"),
                BuiltinStatSpec(id="concurrency", label="默认单号并发上限", value="不限" if def_conc == 0 else str(def_conc), description="可在插件配置中调整"),
                BuiltinStatSpec(id="checkin", label="自动二阶段签到", value="已开启" if auto_chk else "已关闭", description=str(getattr(cfg, "checkin_cron", ""))),
            ],
            row_extras=row_extras,
        )

    def resolve_model_alias(self, requested_id: str) -> tuple[str, str | None] | None:
        if requested_id.lower().startswith("codearts/"):
            return _strip_prefix(requested_id), "cn"
        return None

    async def fetch_models(
        self,
        account: AccountContext | None,
        *,
        region: str = "cn",
        force: bool = False,  # noqa: ARG002
    ) -> list[ModelDescriptor]:
        if account is None or self.ctx is None:
            return []
        cfg = self.ctx.get_config()
        url = f"{cfg.snap_base_url.rstrip('/')}/v1/model/builtin"
        ak, sk, st, proj = _credentials_for(account)
        headers = sign_request(
            method="GET",
            url=url,
            ak=ak,
            sk=sk,
            headers={
                "Agent-Type": "PromptCenter",
                "Content-Type": "application/json",
                "X-Language": cfg.x_language or "zh-cn",
            },
            security_token=st,
            project_id=proj,
            sign_language=True,
        )
        resp = await self.ctx.http_client.get(url, headers=headers)
        if resp.status_code != 200:
            return []
        raw = resp.json()
        records: list[Any] = []
        for k in ("builtinModels", "models", "data", "result", "list", "records", "content", "builtin"):
            val = raw.get(k) if isinstance(raw, dict) else None
            if isinstance(val, list):
                records = val
                break
        if not records and isinstance(raw, list):
            records = raw

        seen: set[str] = set()
        out: list[ModelDescriptor] = []
        for rec in records:
            if not isinstance(rec, dict):
                continue
            enabled = rec.get("enable") if "enable" in rec else rec.get("enabled", True)
            if enabled is not True:
                continue
            if "display_enabled" in rec and rec.get("display_enabled") is not True:
                continue
            mid = _strip_prefix(str(rec.get("id") or rec.get("model_id") or rec.get("modelId") or rec.get("model") or ""))
            if not mid or mid in seen:
                continue
            seen.add(mid)
            limit = rec.get("limit") if isinstance(rec.get("limit"), dict) else {}
            ctx_win = (
                rec.get("context_window")
                or rec.get("contextWindow")
                or limit.get("context")
                or limit.get("input")
                or rec.get("max_input_tokens")
            )
            max_out = rec.get("max_output_tokens") or rec.get("maxOutputTokens") or limit.get("output") or rec.get("max_tokens")
            efforts = rec.get("reasoning_efforts") or rec.get("reasoningEfforts") or rec.get("efforts") or []
            if isinstance(efforts, dict):
                efforts = list(efforts.keys())
            efforts = [str(x) for x in efforts] if isinstance(efforts, list) else []
            ratio = rec.get("credit_ratio") or rec.get("creditRatio") or rec.get("ratio") or rec.get("price_factor")
            try:
                credit_mul = float(ratio) if ratio is not None else None
            except (TypeError, ValueError):
                credit_mul = None
            desc = str(rec.get("description") or rec.get("desc") or rec.get("summary") or rec.get("intro") or "")
            if not desc:
                bits = []
                if credit_mul is not None:
                    bits.append(f"积分倍率 ×{credit_mul:g}")
                if ctx_win:
                    bits.append(f"上下文 {int(ctx_win)}")
                desc = "，".join(bits)
            out.append(
                ModelDescriptor(
                    id=mid,
                    display_name=str(rec.get("name") or rec.get("display_name") or rec.get("model_name") or mid),
                    region=region,
                    context_window=int(ctx_win) if ctx_win else None,
                    max_output_tokens=int(max_out) if max_out else None,
                    supports_tools=True,
                    supports_reasoning=bool(rec.get("reasoning") or efforts) or "deepseek" in mid.lower() or "r1" in mid.lower(),
                    supports_vision=bool(rec.get("supports_images") or rec.get("supportsVision")),
                    reasoning_efforts=efforts,
                    credit_multiplier=credit_mul,
                    price_factor=credit_mul or 1.0,
                    description=desc,
                    raw=rec,
                )
            )
        return out

    async def prepare_request(self, account: AccountContext, req: CanonicalChatRequest) -> PreparedRequest:
        cfg = self.ctx.get_config() if self.ctx else CodeArtsConfig()
        bare = _strip_prefix(req.model)
        low = bare.lower()

        messages = [dict(m) for m in req.messages]
        for m in messages:
            if m.get("role") == "assistant":
                if m.get("tool_calls") and m.get("content") is None:
                    m["content"] = ""
                if low.startswith("deepseek") and "reasoning_content" not in m:
                    m["reasoning_content"] = str(m.get("reasoning") or m.get("reasoning_text") or "")
                if isinstance(m.get("tool_calls"), list):
                    for tc in m["tool_calls"]:
                        if isinstance(tc, dict) and isinstance(tc.get("function"), dict):
                            args = tc["function"].get("arguments")
                            if not isinstance(args, str):
                                tc["function"]["arguments"] = json.dumps(args or {}, ensure_ascii=False)
            elif m.get("role") == "tool" and not isinstance(m.get("content"), str):
                m["content"] = json.dumps(m.get("content") or "", ensure_ascii=False)

        payload: dict[str, Any] = {"model": bare, "messages": messages, "stream": True}
        aliases = {}
        if req.tools:
            payload["tools"] = list(req.tools)
            if req.tool_choice is not None:
                payload["tool_choice"] = req.tool_choice
            aliases = _bridge_custom_tools(payload)
            payload.setdefault("tool_stream", True)
        if _MAX_COMPLETION_MODELS.match(low):
            tok_val = req.max_completion_tokens or req.max_tokens
            if tok_val:
                payload["max_completion_tokens"] = int(tok_val)
            if req.tools and not (low.startswith("gpt-6-astra") or low.startswith("gpt-6.1-sol")):
                payload["reasoning_effort"] = "none"
        else:
            tok_val = req.max_tokens or req.max_completion_tokens
            if tok_val:
                tok_int = int(tok_val)
                if low in _CLAMP_65536_MODELS:
                    tok_int = min(tok_int, 65536)
                payload["max_tokens"] = tok_int

        for fk in ("temperature", "top_p", "presence_penalty", "frequency_penalty", "stop"):
            val = getattr(req, fk, None)
            if val is not None:
                payload[fk] = val
        if req.reasoning_effort and "reasoning_effort" not in payload:
            effort = str(req.reasoning_effort).lower()
            payload["reasoning_effort"] = "high" if effort in ("max", "xhigh", "extra_high") else req.reasoning_effort

        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        url = f"{cfg.snap_base_url.rstrip('/')}/api/v2/chat/completions"
        ak, sk, st, proj = _credentials_for(account)
        extra_h: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
            "x-snap-traceid": uuid.uuid4().hex,
            "model-id": bare,
            "model-name": bare,
            "X-Language": cfg.x_language or "zh-cn",
        }
        sess = req.session_key or ""
        if sess and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", sess):
            extra_h["user-session-id"] = sess

        signed_h = sign_request(
            method="POST",
            url=url,
            ak=ak,
            sk=sk,
            headers=extra_h,
            body=body,
            security_token=st,
            project_id=proj,
            sign_language=True,
        )
        return PreparedRequest(
            url=url, method="POST", headers=signed_h, body=body, model_id=bare, stream_state={"custom_aliases": aliases}
        )

    def classify_error(
        self,
        *,
        http_status: int,
        body: bytes | str | dict[str, Any],
        headers: dict[str, str] | None = None,  # noqa: ARG002
        model_id: str | None = None,
    ) -> UpstreamError:
        text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else (
            json.dumps(body, ensure_ascii=False) if isinstance(body, dict) else str(body)
        )
        if is_session_limit_message(text):
            return UpstreamError(
                UpstreamErrorKind.SESSION_LIMIT,
                text[:300],
                http_status=429,
                upstream_code="session_limit",
                model_id=model_id,
                retry_action="backoff_same_account",
                skip_cooldown=True,
            )
        m = _INFERHUB_ERR_RE.search(text)
        mapped_status = int(m.group(1)) if m else http_status
        if mapped_status in (401, 403):
            return UpstreamError(UpstreamErrorKind.AUTH, text[:300], http_status=mapped_status, model_id=model_id)
        if mapped_status == 429:
            return UpstreamError(UpstreamErrorKind.SOFT_RATE, text[:300], http_status=429, model_id=model_id)
        if mapped_status >= 500:
            return UpstreamError(UpstreamErrorKind.SERVER, text[:300], http_status=mapped_status, model_id=model_id)
        return UpstreamError(UpstreamErrorKind.CLIENT, text[:300], http_status=mapped_status or 400, model_id=model_id)

    async def stream_chat(self, account: AccountContext, prepared: PreparedRequest) -> AsyncIterator[StreamEvent]:  # noqa: ARG002
        assert self.ctx is not None
        aliases: dict[str, str] = (prepared.stream_state or {}).get("custom_aliases") or {}
        custom_bufs: dict[int, dict[str, str]] = {}

        async with self.ctx.http_client.stream(
            prepared.method, prepared.url, headers=prepared.headers, content=prepared.body
        ) as resp:
            ct = resp.headers.get("content-type", "").lower()
            if resp.status_code != 200 or "application/json" in ct or "text/html" in ct:
                raw = await resp.aread()
                if resp.status_code != 200 or "text/html" in ct:
                    raise self.classify_error(http_status=resp.status_code, body=raw, model_id=prepared.model_id)
                try:
                    parsed = json.loads(raw.decode("utf-8", errors="replace"))
                    if isinstance(parsed, dict) and ("error" in parsed or is_session_limit_message(str(parsed))):
                        raise self.classify_error(http_status=200, body=raw, model_id=prepared.model_id)
                except UpstreamError:
                    raise
                except Exception:
                    pass

            last_usage: UsageData | None = None
            async for line in resp.aiter_lines():
                s = line.strip()
                if not s:
                    continue
                if s.startswith("data:"):
                    s = s[5:].strip()
                if s == "[DONE]":
                    break
                try:
                    chunk = json.loads(s)
                except ValueError:
                    continue
                if not isinstance(chunk, dict):
                    continue
                if "error" in chunk or is_session_limit_message(json.dumps(chunk, ensure_ascii=False)):
                    raise self.classify_error(http_status=200, body=chunk, model_id=prepared.model_id)
                # Unwrap envelope if nested
                inner = chunk.get("data") or chunk.get("result") or chunk.get("response")
                if isinstance(inner, dict) and ("choices" in inner or "message" in inner):
                    chunk = inner
                u = chunk.get("usage")
                if isinstance(u, dict):
                    ptd = u.get("prompt_tokens_details") or {}
                    last_usage = UsageData(
                        prompt_tokens=int(u.get("prompt_tokens", 0) or 0),
                        completion_tokens=int(u.get("completion_tokens", 0) or 0),
                        total_tokens=int(u.get("total_tokens", 0) or 0),
                        cached_tokens=int(ptd.get("cached_tokens", 0) or 0),
                    )
                for ch in chunk.get("choices") or []:
                    if not isinstance(ch, dict):
                        continue
                    delta = ch.get("delta") or ch.get("message") or {}
                    fr = ch.get("finish_reason")
                    tcs = delta.get("tool_calls")
                    normal_tcs = []
                    if isinstance(tcs, list):
                        for tc in tcs:
                            idx = int(tc.get("index", 0))
                            fn = tc.get("function") or {}
                            fname = str(fn.get("name") or "")
                            if fname in aliases or idx in custom_bufs:
                                slot = custom_bufs.setdefault(idx, {"id": tc.get("id", ""), "name": fname, "args": ""})
                                if tc.get("id"):
                                    slot["id"] = tc["id"]
                                if fname:
                                    slot["name"] = fname
                                if fn.get("arguments"):
                                    slot["args"] += str(fn["arguments"])
                            else:
                                normal_tcs.append(tc)

                    if fr and custom_bufs and fr not in ("length", "content_filter"):
                        restored = []
                        for idx in sorted(custom_bufs.keys()):
                            slot = custom_bufs.pop(idx)
                            orig_name = aliases.get(slot["name"], slot["name"])
                            try:
                                parsed_in = json.loads(slot["args"]).get("input", "")
                            except Exception:
                                parsed_in = slot["args"]
                            restored.append(
                                {
                                    "index": idx,
                                    "id": slot["id"] or f"call_{uuid.uuid4().hex[:12]}",
                                    "type": "custom",
                                    "custom": {"name": orig_name, "input": str(parsed_in)},
                                }
                            )
                        yield StreamEvent(kind=StreamEventKind.DELTA, custom_tool_calls=restored, finish_reason=fr, usage=last_usage)
                        continue

                    yield StreamEvent(
                        kind=StreamEventKind.DELTA,
                        content=delta.get("content"),
                        reasoning_content=delta.get("reasoning_content"),
                        tool_calls=normal_tcs or None,
                        finish_reason=fr,
                        usage=last_usage,
                    )

            yield StreamEvent(kind=StreamEventKind.FINISH, finish_reason="stop", usage=last_usage)
            yield StreamEvent(kind=StreamEventKind.DONE)

    def account_needs_refresh(self, account: AccountContext, skew_seconds: int) -> bool:
        if account.kind != "oauth":
            return False
        sec = account.secrets
        if not sec.get("refresh_token") or not sec.get("dpop"):
            return False
        exp = float(sec.get("expires_at") or 0)
        return exp > 0 and (exp - time.time() <= skew_seconds)

    async def refresh_account(self, account: AccountContext, *, force: bool = False) -> RefreshOutcome:  # noqa: ARG002
        """Fully async DPoP-bound OAuth refresh (fixes standalone sync httpx blocking)."""
        assert self.ctx is not None
        sec = dict(account.secrets)
        rt = str(sec.get("refresh_token") or "")
        dpop = sec.get("dpop")
        if not rt or not isinstance(dpop, dict):
            return RefreshOutcome(updated=False, mark_reauth=True, error="Non-refreshable CodeArts session")
        cfg = self.ctx.get_config()
        sts_url = str(cfg.oauth_sts_url)
        proof = build_dpop_proof(dpop, "POST", sts_url)
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "DPoP": proof,
            "x-agent-user-account": str(sec.get("account_id") or account.external_uid or ""),
        }
        form = {
            "grant_type": "refresh_token",
            "client_id": str(sec.get("client_id") or cfg.oauth_client_id),
            "refresh_token": rt,
        }
        resp = await self.ctx.http_client.post(sts_url, data=form, headers=headers)
        if resp.status_code != 200:
            return RefreshOutcome(updated=False, mark_reauth=resp.status_code in (400, 401, 403), error=f"STS refresh HTTP {resp.status_code}")
        data = resp.json()
        creds = data.get("credentials") or {}
        if not creds.get("access_key_id") or not creds.get("secret_access_key"):
            return RefreshOutcome(updated=False, mark_reauth=True, error="Missing STS credentials in refresh response")
        sec["access_key_id"] = creds["access_key_id"]
        sec["secret_access_key"] = creds["secret_access_key"]
        sec["security_token"] = creds.get("security_token", "")
        if data.get("refresh_token"):
            sec["refresh_token"] = data["refresh_token"]
        if creds.get("expiration"):
            try:
                sec["expires_at"] = datetime.fromisoformat(str(creds["expiration"]).replace("Z", "+00:00")).timestamp()
            except Exception:
                sec["expires_at"] = time.time() + 3600
        return RefreshOutcome(updated=True, secrets=sec)

    async def start_auth_flow(
        self,
        flow_id: str,
        params: dict[str, Any],
        *,
        region: str = "cn",
        target_account: AccountContext | None = None,
    ) -> AuthFlowSession:
        assert self.ctx is not None
        cfg = self.ctx.get_config()
        sid = str(uuid.uuid4())
        now = time.time()

        if flow_id == "aksk":
            ak = str(params.get("ak") or "").strip()
            sk = str(params.get("sk") or "").strip()
            if not ak or not sk:
                raise ValueError("AK and SK are required")
            bundle = ImportedAccountBundle(
                external_uid=f"aksk-{hashlib.sha256(ak.encode()).hexdigest()[:12]}",
                region="cn",
                alias=str(params.get("alias") or ak[:8]),
                kind="aksk",
                secrets={
                    "ak": ak,
                    "sk": sk,
                    "security_token": str(params.get("security_token") or ""),
                    "project_id": str(params.get("project_id") or ""),
                },
            )
            return AuthFlowSession(
                session_id=sid,
                plugin_id=self.manifest.id,
                flow_id=flow_id,
                region=region,
                target_account_id=target_account.id if target_account else None,
                status="pending",
                message="保存 AK/SK 凭证中...",
                created_at=now,
                expires_at=now + 60,
                metadata={"bundle": bundle.model_dump(mode="json")},
            )

        pkce = generate_pkce_pair()
        ticket_id = secrets.token_bytes(32).hex()
        dpop = generate_p256_jwk_pair()
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
        sock.close()
        query = urlencode(
            {
                "locale": cfg.oauth_locale,
                "client_id": cfg.oauth_client_id,
                "port": str(port),
                "code_challenge": pkce.code_challenge,
                "code_challenge_method": "SHA-256",
                "ticket_id": ticket_id,
            }
        )
        auth_url = f"{cfg.oauth_portal_url.rstrip('/')}/authorize?{query}"
        self._login_sessions[sid] = {
            "pkce": pkce,
            "ticket_id": ticket_id,
            "dpop": dpop,
            "port": port,
            "alias": str(params.get("alias") or ""),
            "target_id": target_account.id if target_account else None,
        }
        return AuthFlowSession(
            session_id=sid,
            plugin_id=self.manifest.id,
            flow_id=flow_id,
            region=region,
            target_account_id=target_account.id if target_account else None,
            status="pending",
            auth_url=auth_url,
            callback_url=f"http://127.0.0.1:{port}/oauth/callback",
            message="官方 CLI 使用系统分配的本机回调端口。授权完成后请粘贴地址栏中的完整回调 URL。",
            created_at=now,
            expires_at=now + 300,
        )

    async def poll_auth_flow(self, session: AuthFlowSession) -> AuthFlowPollResult:
        if session.flow_id == "aksk":
            bundle_raw = session.metadata.get("bundle")
            if isinstance(bundle_raw, dict):
                return AuthFlowPollResult(
                    status="completed",
                    message="AK/SK 账号已添加",
                    account_bundle=ImportedAccountBundle.model_validate(bundle_raw),
                )
        return AuthFlowPollResult(status="pending", message="等待粘贴并提交回调 URL...")

    async def submit_auth_callback(self, session: AuthFlowSession, callback_url: str) -> AuthFlowPollResult:
        assert self.ctx is not None
        st = self._login_sessions.get(session.session_id)
        if not st:
            return AuthFlowPollResult(status="expired", message="Login session expired")
        if len(callback_url) > 4096 or "#" in callback_url or "@" in callback_url:
            raise ValueError("Invalid callback URL format")
        parsed = urlsplit(callback_url.strip())
        if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost", "::1") or parsed.path != "/oauth/callback":
            raise ValueError("Callback URL must be http://127.0.0.1:<port>/oauth/callback")
        qs = parse_qs(parsed.query)
        code = (qs.get("code") or [""])[0]
        secret = (qs.get("secret") or [""])[0]
        if bool(code) == bool(secret):
            raise ValueError("Callback URL must contain exactly one of 'code' or 'secret'")

        cfg = self.ctx.get_config()
        if secret:
            url = f"{cfg.snap_base_url.rstrip('/')}/snap-manager/v1/login/ticket"
            data: dict[str, Any] = {}
            last_status = 0
            for _attempt in range(10):
                resp = await self.ctx.http_client.get(url, params={"ticket_id": st["ticket_id"], "secret": secret})
                last_status = resp.status_code
                if resp.status_code == 200:
                    parsed = resp.json()
                    data = parsed if isinstance(parsed, dict) else {}
                    creds_try = data.get("credential") or data.get("credentials") or data
                    if isinstance(creds_try, dict) and (creds_try.get("access") or creds_try.get("access_key_id")):
                        break
                await asyncio.sleep(1)
            else:
                raise ValueError(f"Ticket exchange failed: HTTP {last_status}")
            creds = data.get("credential") or data.get("credentials") or data
            if not isinstance(creds, dict):
                raise ValueError("Ticket response is missing credential object")
            bundle = ImportedAccountBundle(
                external_uid=str(data.get("account_id") or uuid.uuid4().hex[:12]),
                region="cn",
                alias=st["alias"] or "CodeArts Ticket",
                kind="oauth",
                secrets={
                    "access_key_id": str(creds.get("access_key_id") or creds.get("access") or ""),
                    "secret_access_key": str(creds.get("secret_access_key") or creds.get("secret") or ""),
                    "security_token": str(creds.get("security_token") or creds.get("securitytoken") or ""),
                    "source": "oauth-ticket",
                },
            )
        else:
            sts_url = str(cfg.oauth_sts_url)
            proof = build_dpop_proof(st["dpop"], "POST", sts_url)
            redirect_uri = f"http://127.0.0.1:{parsed.port or st['port']}/oauth/callback"
            form = {
                "client_id": cfg.oauth_client_id,
                "code": code,
                "code_verifier": st["pkce"].code_verifier,
                "grant_type": "authorization_code",
                "redirect_uri": redirect_uri,
            }
            resp = await self.ctx.http_client.post(sts_url, data=form, headers={"DPoP": proof})
            if resp.status_code != 200:
                raise ValueError(f"STS token exchange failed: HTTP {resp.status_code}")
            data = resp.json()
            creds = data.get("credentials") or data.get("credential") or {}
            if isinstance(creds, dict):
                creds = {
                    "access_key_id": creds.get("access_key_id") or creds.get("access") or "",
                    "secret_access_key": creds.get("secret_access_key") or creds.get("secret") or "",
                    "security_token": creds.get("security_token") or creds.get("securitytoken") or "",
                    "expiration": creds.get("expiration") or creds.get("expires_at"),
                }
            exp = time.time() + 3600
            if creds.get("expiration"):
                try:
                    exp = datetime.fromisoformat(str(creds["expiration"]).replace("Z", "+00:00")).timestamp()
                except Exception:
                    pass
            bundle = ImportedAccountBundle(
                external_uid=str(data.get("account_id") or hashlib.sha256(str(creds.get("access_key_id", "")).encode()).hexdigest()[:12]),
                region="cn",
                alias=st["alias"] or "CodeArts OAuth",
                kind="oauth",
                secrets={
                    "access_key_id": creds.get("access_key_id", ""),
                    "secret_access_key": creds.get("secret_access_key", ""),
                    "security_token": creds.get("security_token", ""),
                    "refresh_token": data.get("refresh_token", ""),
                    "expires_at": exp,
                    "client_id": cfg.oauth_client_id,
                    "dpop": st["dpop"],
                    "source": "oauth",
                },
            )
        self._login_sessions.pop(session.session_id, None)
        return AuthFlowPollResult(
            status="completed",
            message="CodeArts OAuth 授权成功",
            reauth_account_id=st["target_id"],
            account_bundle=bundle,
        )

    async def cancel_auth_flow(self, session: AuthFlowSession) -> None:
        self._login_sessions.pop(session.session_id, None)

    async def import_account(self, format_id: str, payload: dict[str, Any]) -> list[ImportedAccountBundle]:  # noqa: ARG002
        files = payload.get("files") if isinstance(payload.get("files"), list) else [payload]
        out: list[ImportedAccountBundle] = []
        for doc in files:
            if not isinstance(doc, dict):
                continue
            acc = doc.get("account") if isinstance(doc.get("account"), dict) else doc
            oauth_sess = doc.get("oauth_session") if isinstance(doc.get("oauth_session"), dict) else None
            kind = str(acc.get("kind") or ("oauth" if oauth_sess else "aksk"))
            secrets_dict = dict(oauth_sess or {})
            for k in ("ak", "sk", "security_token", "project_id"):
                if acc.get(k):
                    secrets_dict[k] = acc[k]
            out.append(
                ImportedAccountBundle(
                    external_uid=str(acc.get("id") or acc.get("account_id") or "") or None,
                    region="cn",
                    alias=str(acc.get("name") or acc.get("alias") or "CodeArts"),
                    kind=kind,
                    enabled=bool(acc.get("enabled", True)),
                    concurrency_limit=int(acc.get("chat_concurrency_limit") or 0),
                    secrets=secrets_dict,
                )
            )
        return out

    async def export_account(self, account: AccountContext) -> ExportedCredentialFile:
        doc = {
            "version": 1,
            "account": {
                "id": account.external_uid or account.id,
                "name": account.alias,
                "kind": account.kind,
                "enabled": account.enabled,
                "chat_concurrency_limit": account.concurrency_limit,
                "ak": account.secrets.get("ak", ""),
                "sk": account.secrets.get("sk", ""),
                "security_token": account.secrets.get("security_token", ""),
                "project_id": account.secrets.get("project_id", ""),
            },
            "oauth_session": account.secrets if account.kind == "oauth" else None,
        }
        return ExportedCredentialFile(
            filename=f"codearts-{account.id[:8]}.json",
            content=json.dumps(doc, ensure_ascii=False, indent=2).encode("utf-8"),
        )

    async def fetch_quota(self, account: AccountContext) -> QuotaSnapshot | None:
        assert self.ctx is not None
        cfg = self.ctx.get_config()
        url = f"{cfg.snap_base_url.rstrip('/')}/snap-manager/v1/statistics/plugin"
        ak, sk, st, proj = _credentials_for(account)
        hdrs = sign_request(
            method="GET",
            url=url,
            ak=ak,
            sk=sk,
            headers={"Content-Type": "application/json", "X-Language": cfg.x_language or "zh-cn"},
            security_token=st,
            project_id=proj,
            sign_language=False,
        )
        resp = await self.ctx.http_client.get(url, headers=hdrs)
        if resp.status_code != 200:
            return None
        return _extract_quota(resp.json())

    async def execute_action(
        self, action_id: str, account: AccountContext | None, params: dict[str, Any]  # noqa: ARG002
    ) -> ActionResult:
        if account is None or self.ctx is None:
            return ActionResult(ok=False, message="Account required")
        if action_id == "probe":
            snap = await self.fetch_quota(account)
            if snap is None:
                return ActionResult(ok=False, message="探测失败")
            return ActionResult(
                ok=True,
                message=f"探测成功 ({snap.plan}): 剩余 {snap.total_remaining}",
                quota=snap,
                state_patch={"quota_buckets": [b.model_dump() for b in snap.buckets], "credits_remaining": snap.total_remaining},
            )
        if action_id == "checkin":
            return await self._run_two_phase_checkin(account)
        if action_id == "benefit_claim":
            return await self._claim_benefit(account)
        return ActionResult(ok=False, message=f"Unknown action: {action_id}")

    async def _run_two_phase_checkin(self, account: AccountContext) -> ActionResult:
        assert self.ctx is not None
        cfg = self.ctx.get_config()
        base = cfg.snap_base_url.rstrip("/")
        ak, sk, st, proj = _credentials_for(account)
        lang = cfg.x_language or "zh-cn"
        now_iso = datetime.now(timezone.utc).isoformat()

        # 1. Verify credit package eligibility
        stat_url = f"{base}/snap-manager/v1/statistics/plugin"
        sr = await self.ctx.http_client.get(
            stat_url,
            headers=sign_request(method="GET", url=stat_url, ak=ak, sk=sk, headers={"Content-Type": "application/json", "X-Language": lang}, security_token=st, project_id=proj, sign_language=False),
        )
        if sr.status_code != 200:
            return ActionResult(ok=False, message=f"状态查询失败: HTTP {sr.status_code}", state_patch={"last_checkin": "error", "last_checkin_at": now_iso})
        sdata = sr.json()
        pkg = sdata.get("package") if isinstance(sdata.get("package"), dict) else None
        if pkg is None or pkg.get("is_credit_package") is not True:
            return ActionResult(ok=True, status="ineligible", message="Token 包账号无需每日签到", state_patch={"last_checkin": "ineligible", "last_checkin_at": now_iso})

        # 2. Fetch campaigns
        del_url = f"{base}/v1/ops/delivery?channel=DESKTOP"
        dr = await self.ctx.http_client.get(
            del_url,
            headers=sign_request(
                method="GET", url=del_url, ak=ak, sk=sk,
                headers={"Agent-Type": "PromptCenter", "Content-Type": "application/json", "x-snap-traceid": uuid.uuid4().hex, "X-Language": lang},
                security_token=st, project_id=proj, sign_language=True,
            ),
        )
        if dr.status_code != 200:
            return ActionResult(ok=False, message=f"活动查询失败: HTTP {dr.status_code}")
        raw_camps = dr.json()
        camps = raw_camps if isinstance(raw_camps, list) else (raw_camps.get("data") or raw_camps.get("campaigns") or [])
        # Desktop findDailyClaimActivity: type daily_claim/DAILY_CLAIM, claimable, not claimed.
        camp = None
        for item in camps if isinstance(camps, list) else []:
            if not isinstance(item, dict):
                continue
            typ = str(item.get("type") or item.get("campaignType") or "")
            status = str(item.get("status") or "").upper()
            if typ not in ("daily_claim", "DAILY_CLAIM"):
                continue
            if item.get("claimable") is False or item.get("claimed") or status in _CLAIMED_STATUSES:
                continue
            camp = item
            break
        try:
            from zoneinfo import ZoneInfo
            biz_date = datetime.now(ZoneInfo("Asia/Shanghai")).strftime("%Y-%m-%d")
        except Exception:
            biz_date = datetime.now().strftime("%Y-%m-%d")
        try:
            existing = await self.ctx.wal_journal.get(account.id, biz_date)
        except JournalCorruptError as exc:
            return ActionResult(ok=False, status="corrupt", message=f"WAL 日志损坏，拒绝重复签到: {exc}")
        if existing:
            st_name = str(existing.get("state") or "")
            return ActionResult(
                ok=st_name in ("success", "already"),
                status=st_name,
                message=f"今日签到已执行过（{st_name}），不再重试",
                data=existing,
                state_patch={"last_checkin": st_name, "last_checkin_at": now_iso},
            )
        if camp is None:
            login_camps = []
            for item in camps if isinstance(camps, list) else []:
                if not isinstance(item, dict):
                    continue
                typ = str(item.get("type") or item.get("campaignType") or "")
                title = str(item.get("title") or item.get("name") or item.get("campaignName") or "")
                status = str(item.get("status") or "").upper()
                if typ not in ("USER_LOGIN", "user_login"):
                    continue
                if "每日签到" not in title and "daily" not in title.lower():
                    continue
                if item.get("claimed") or status in _CLAIMED_STATUSES:
                    continue
                login_camps.append(item)
            if len(login_camps) == 1:
                camp = login_camps[0]
        if camp is None:
            await self.ctx.wal_journal.put(account.id, biz_date, "already", {"reason": "no_daily_claim"})
            return ActionResult(ok=True, status="already", message="暂无可领取签到活动", state_patch={"last_checkin": "already", "last_checkin_at": now_iso})

        cid = camp.get("id") or camp.get("campaignId")
        benefit_id = None
        actions = camp.get("claimActions") if isinstance(camp.get("claimActions"), list) else []
        for act in actions:
            if isinstance(act, dict) and str(act.get("status") or "").upper() == "ELIGIBLE" and act.get("benefitId") is not None:
                benefit_id = act.get("benefitId")
                break
        claim_body: dict[str, Any] = {"campaignId": cid, "idempotentKey": f"claim_{uuid.uuid4().hex}", "channel": "DESKTOP"}
        if benefit_id is not None:
            claim_body["benefitId"] = benefit_id
        attempt_id = uuid.uuid4().hex
        await self.ctx.wal_journal.put(account.id, biz_date, "claim_attempting", {"campaignId": cid}, attempt_id=attempt_id)
        claim_url = f"{base}/v1/ops/claim"
        cbody = json.dumps(claim_body).encode("utf-8")
        try:
            cr = await self.ctx.http_client.post(
                claim_url,
                content=cbody,
                headers=sign_request(
                    method="POST", url=claim_url, ak=ak, sk=sk, body=cbody,
                    headers={"Agent-Type": "PromptCenter", "Content-Type": "application/json", "X-Language": lang},
                    security_token=st, project_id=proj, sign_language=True,
                ),
            )
        except Exception as exc:
            await self.ctx.wal_journal.put(account.id, biz_date, "ambiguous", {"error": str(exc)}, attempt_id=attempt_id)
            return ActionResult(ok=False, status="ambiguous", message=f"签到结果不确定（已锁定防重发）: {exc}", state_patch={"last_checkin": "ambiguous", "last_checkin_at": now_iso})
        cdata = cr.json() if cr.text else {}
        code = str(cdata.get("code") or cdata.get("error_code") or "")
        if code in ("40001", "E40001"):
            await self.ctx.wal_journal.put(account.id, biz_date, "already", cdata, attempt_id=attempt_id)
            return ActionResult(ok=True, status="already", message="今日已签到", state_patch={"last_checkin": "already", "last_checkin_at": now_iso})
        if cr.status_code >= 400:
            await self.ctx.wal_journal.put(account.id, biz_date, "failed", {"http": cr.status_code, "data": cdata}, attempt_id=attempt_id)
            return ActionResult(ok=False, message=f"签到领取失败: HTTP {cr.status_code}", state_patch={"last_checkin": "failed", "last_checkin_at": now_iso})
        root = cdata.get("data") or cdata.get("result") or cdata
        rec_id = (root.get("userBenefitId") or root.get("id")) if isinstance(root, dict) else None
        if rec_id:
            conf_url = f"{base}/v1/ops/confirm"
            conf_body = json.dumps({"userBenefitId": rec_id}).encode("utf-8")
            conf_r = await self.ctx.http_client.post(
                conf_url,
                content=conf_body,
                headers=sign_request(
                    method="POST", url=conf_url, ak=ak, sk=sk, body=conf_body,
                    headers={"Agent-Type": "PromptCenter", "Content-Type": "application/json", "X-Language": lang},
                    security_token=st, project_id=proj, sign_language=True,
                ),
            )
            if conf_r.status_code >= 400:
                await self.ctx.wal_journal.put(account.id, biz_date, "confirm_failed", {"http": conf_r.status_code}, attempt_id=attempt_id)
                return ActionResult(ok=False, message=f"二阶段确认失败: HTTP {conf_r.status_code}", state_patch={"last_checkin": "confirm_failed", "last_checkin_at": now_iso})
        await self.ctx.wal_journal.put(account.id, biz_date, "success", {"campaignId": cid}, attempt_id=attempt_id)
        return ActionResult(ok=True, message="签到确认完成", state_patch={"last_checkin": "success", "last_checkin_at": now_iso})

    async def _claim_benefit(self, account: AccountContext) -> ActionResult:
        assert self.ctx is not None
        cfg = self.ctx.get_config()
        url = f"{cfg.opengw_base_url.rstrip('/')}/api/v1/benefit/claim"
        ak, sk, st, proj = _credentials_for(account)
        body = b"{}"
        resp = await self.ctx.http_client.post(
            url,
            content=body,
            headers=sign_request(
                method="POST", url=url, ak=ak, sk=sk, body=body,
                headers={"Content-Type": "application/json", "x-snap-traceid": uuid.uuid4().hex},
                security_token=st, project_id=proj, sign_language=False,
            ),
        )
        data = resp.json() if resp.text else {}
        if resp.status_code == 200 and data.get("error_code") == "0000":
            return ActionResult(ok=True, message="限时权益领取成功", state_patch={"last_benefit": "claimed", "last_benefit_at": datetime.now(timezone.utc).isoformat()})
        return ActionResult(ok=False, message=str(data.get("error_msg") or f"HTTP {resp.status_code}"))

    async def get_account_detail_sections(self, account: AccountContext) -> list[DetailSection]:
        sections: list[DetailSection] = []
        buckets = account.state.get("quota_buckets")
        if isinstance(buckets, list) and buckets:
            sections.append(DetailSection(id="quota", title="额度统计", kind="progress_bars", data=buckets))
        sections.append(
            DetailSection(
                id="meta",
                title="CodeArts 账号属性",
                kind="kv_grid",
                data={
                    "认证方式": "OAuth (PKCE+DPoP)" if account.kind == "oauth" else "IAM AK/SK",
                    "最近签到": account.state.get("last_checkin") or "未签到",
                    "限时权益": account.state.get("last_benefit") or "-",
                },
            )
        )
        return sections

    def get_scheduled_jobs(self) -> list[ScheduledJobSpec]:
        cfg = self.ctx.get_config() if self.ctx else CodeArtsConfig()
        return [
            ScheduledJobSpec(
                id="daily_checkin",
                label="CodeArts 每日二阶段签到",
                trigger="cron",
                cron=str(getattr(cfg, "checkin_cron", "0 8 * * *")),
                timezone=str(getattr(cfg, "timezone", "Asia/Shanghai")),
                enabled=bool(getattr(cfg, "scheduler_enabled", True)),
                handler_name="run_scheduled_job",
            )
        ]

    async def run_scheduled_job(self, job_id: str) -> dict[str, Any]:
        if job_id != "daily_checkin" or self.ctx is None:
            return {"skipped": True}
        accounts = await self.ctx.get_accounts(enabled_only=True)
        done = 0
        for acc in accounts:
            if acc.reauth_required:
                continue
            res = await self._run_two_phase_checkin(acc)
            if res.state_patch:
                await self.ctx.update_account_state(acc.id, res.state_patch)
            done += 1
        return {"processed": done}
