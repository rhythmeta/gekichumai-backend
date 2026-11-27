import { Database } from "../db/database.js";
import type { Env } from "../env.js";
import { sendEmail } from "../lib/email.js";
import { buildHandle, parseStringArray } from "./oauth-app.service.js";

export type OAuthReviewNotificationResult = {
	sent: number;
	skipped: number;
};

type NotifiableAppRow = {
	id: string;
	name: string;
	description: string;
	websiteUrl: string | null;
	redirectUris: string;
	scopes: string;
	status: string;
	createdAt: string;
	updatedAt: string;
	developerEmail: string;
	developerUsername: string;
	developerUsernameDiscriminator: string;
};

type RenderedEmail = {
	subject: string;
	html: string;
	text: string;
};

const escapeHtml = (value: string): string =>
	value.replace(/[&<>"']/gu, (character) => {
		switch (character) {
			case "&":
				return "&amp;";
			case "<":
				return "&lt;";
			case ">":
				return "&gt;";
			case '"':
				return "&quot;";
			default:
				return "&#39;";
		}
	});

export type OAuthReviewEmailInput = {
	appName: string;
	description: string;
	websiteUrl: string | null;
	redirectUris: string[];
	scopes: string[];
	developerHandle: string;
	developerEmail: string;
	submittedAt: string;
	dashboardUrl: string;
};

const formatSubmittedAt = (value: string): string => {
	const date = new Date(value);
	if (Number.isNaN(date.getTime())) return value;
	try {
		return new Intl.DateTimeFormat("zh-CN", {
			dateStyle: "medium",
			timeStyle: "short",
			timeZone: "Asia/Shanghai",
			hour12: false,
		}).format(date);
	} catch {
		return date.toISOString();
	}
};

const fieldRow = (label: string, value: string): string =>
	`<tr><td style="padding:6px 0;vertical-align:top;width:84px;font-size:13px;color:#6b7280;white-space:nowrap;">${escapeHtml(label)}</td><td style="padding:6px 0;font-size:13px;line-height:1.6;color:#111827;word-break:break-word;overflow-wrap:anywhere;">${value}</td></tr>`;

const scopeChip = (scope: string): string =>
	`<span style="display:inline-block;max-width:100%;margin:0 6px 6px 0;padding:2px 8px;border-radius:999px;background:#f0fdfa;color:#0f766e;border:1px solid #99f6e4;font-size:12px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all;overflow-wrap:anywhere;">${escapeHtml(scope)}</span>`;

const redirectList = (uris: string[]): string =>
	uris.length === 0
		? "设备码（无回调）"
		: uris
				.map(
					(uri) =>
						`<div style="margin:0 0 4px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#111827;word-break:break-all;overflow-wrap:anywhere;">${escapeHtml(uri)}</div>`,
				)
				.join("");

/**
 * Builds the administrator review notification. The HTML uses inline styles
 * and a table layout so it renders consistently in common mail clients.
 */
export const renderOAuthReviewEmail = (
	input: OAuthReviewEmailInput,
): RenderedEmail => {
	const submittedAt = formatSubmittedAt(input.submittedAt);
	const modeText =
		input.redirectUris.length > 0
			? `回调地址：\n${input.redirectUris.map((uri) => `  - ${uri}`).join("\n")}`
			: "设备码（无回调）";
	const text = [
		`应用名称：${input.appName}`,
		`开发者：${input.developerHandle} <${input.developerEmail}>`,
		`描述：${input.description || "（未填写）"}`,
		`网站：${input.websiteUrl || "（未填写）"}`,
		`授权方式：${modeText}`,
		`权限 scopes：${input.scopes.join(", ")}`,
		`提交时间：${submittedAt}`,
		`管理入口：${input.dashboardUrl}（登录后进入「开发者 → 待审核应用」）`,
	].join("\n");

	const html = `<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(input.appName)}</title></head>
<body style="margin:0;padding:0;background:#f4f5f7;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',Arial,'PingFang SC','Microsoft YaHei',sans-serif;color:#111827;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f5f7;padding:28px 12px;">
    <tr><td align="center">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="width:100%;max-width:600px;table-layout:fixed;background:#ffffff;border-radius:14px;overflow:hidden;box-shadow:0 1px 3px rgba(16,24,40,.1);">
        <tr><td style="background:linear-gradient(135deg,#0f766e,#0d9488);padding:22px 28px;">
          <div style="font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:#ccfbf1;">Rhythmeta</div>
          <div style="margin-top:6px;font-size:21px;font-weight:700;color:#ffffff;">新的 OAuth 应用待审核</div>
        </td></tr>
        <tr><td style="padding:24px 28px 4px;">
          <p style="margin:0 0 18px;font-size:14px;line-height:1.65;color:#374151;">
            应用 <strong>${escapeHtml(input.appName)}</strong> 已提交审核，请尽快处理。
          </p>
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="width:100%;table-layout:fixed;border-top:1px solid #e5e7eb;border-bottom:1px solid #e5e7eb;padding:6px 0;">
            ${fieldRow("开发者", `${escapeHtml(input.developerHandle)} &lt;${escapeHtml(input.developerEmail)}&gt;`)}
            ${fieldRow("描述", escapeHtml(input.description || "（未填写）"))}
            ${fieldRow("网站", input.websiteUrl ? `<a href="${escapeHtml(input.websiteUrl)}" style="color:#0d9488;text-decoration:none;">${escapeHtml(input.websiteUrl)}</a>` : "（未填写）")}
            ${fieldRow("授权方式", redirectList(input.redirectUris))}
            ${fieldRow("权限 scopes", input.scopes.length > 0 ? input.scopes.map(scopeChip).join("") : "（无）")}
            ${fieldRow("提交时间", escapeHtml(submittedAt))}
          </table>
          <div style="margin:24px 0 8px;">
            <a href="${escapeHtml(input.dashboardUrl)}" style="display:inline-block;background:#0d9488;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;padding:11px 20px;border-radius:8px;">打开审核队列</a>
          </div>
          <p style="margin:0;font-size:12px;line-height:1.6;color:#6b7280;">登录后进入「开发者 → 待审核应用」进行审核。</p>
        </td></tr>
        <tr><td style="padding:18px 28px 24px;">
          <hr style="border:none;border-top:1px solid #e5e7eb;margin:0 0 12px;">
          <p style="margin:0;font-size:12px;line-height:1.6;color:#9ca3af;">这封邮件由 Rhythmeta 自动发送，请勿直接回复。如果你不是管理员，可以忽略。</p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>`;

	return {
		subject: `[Rhythmeta] 新的 OAuth 应用待审核: ${input.appName}`,
		html,
		text,
	};
};

/**
 * Emails every active, verified administrator when an OAuth application enters
 * (or re-enters) the pending review queue.
 *
 * Emails are sent one administrator at a time so recipients are never exposed
 * to each other. Delivery failures are counted, never thrown, and no address,
 * secret or token is logged.
 */
export class OAuthReviewNotifierService {
	constructor(
		private readonly db: Database,
		private readonly env: Env,
	) {}

	async notifyPendingApp(
		appId: string,
	): Promise<OAuthReviewNotificationResult> {
		const result: OAuthReviewNotificationResult = { sent: 0, skipped: 0 };
		try {
			const app = await this.db.get<NotifiableAppRow>(
				`SELECT app.id AS id,app.name AS name,app.description AS description,
				app.websiteUrl AS websiteUrl,app.redirectUris AS redirectUris,app.scopes AS scopes,
				app.status AS status,app.createdAt AS createdAt,app.updatedAt AS updatedAt,
				u.email AS developerEmail,u.username AS developerUsername,
				u.usernameDiscriminator AS developerUsernameDiscriminator
				FROM oauth_apps app
				JOIN users u ON u.id = app.developerId
				WHERE app.id=? AND app.status='pending'`,
				appId,
			);
			if (!app) return result;

			const admins = await this.db.all<{ email: string }>(
				`SELECT email FROM users
				WHERE isAdmin=1 AND status='active' AND emailVerifiedAt IS NOT NULL
				ORDER BY createdAt, id`,
			);
			if (admins.length === 0) return result;
			if (!this.env.RESEND_API_KEY) {
				result.skipped = admins.length;
				return result;
			}

			const message = this.render(app);
			for (const admin of admins) {
				const sent = await sendEmail(this.env, {
					to: admin.email,
					subject: message.subject,
					html: message.html,
					text: message.text,
				});
				if (sent) result.sent += 1;
				else result.skipped += 1;
			}
			if (result.skipped > 0) {
				console.warn("oauth_review_notification_skipped", {
					skipped: result.skipped,
				});
			}
		} catch (error) {
			// Never surface notification failures to the API response.
			console.warn("oauth_review_notification_failed", {
				errorType: error instanceof Error ? error.name : "unknown",
			});
			result.skipped += 1;
		}
		return result;
	}

	private render(app: NotifiableAppRow): RenderedEmail {
		const developerHandle = buildHandle(
			app.developerUsername,
			app.developerUsernameDiscriminator,
		);
		return renderOAuthReviewEmail({
			appName: app.name,
			description: app.description,
			websiteUrl: app.websiteUrl,
			redirectUris: parseStringArray(app.redirectUris),
			scopes: parseStringArray(app.scopes),
			developerHandle,
			developerEmail: app.developerEmail,
			submittedAt: app.updatedAt ?? app.createdAt,
			dashboardUrl: `${this.env.APP_PUBLIC_URL.replace(/\/+$/u, "")}/`,
		});
	}
}
