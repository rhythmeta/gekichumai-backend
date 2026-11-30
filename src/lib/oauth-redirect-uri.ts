/**
 * Redirect URI safety rules shared by application registration and the
 * authorization runtime.
 *
 * A registered redirect URI is eventually handed to `window.location.assign` by
 * the dashboard, so executable or local-resource schemes must never be accepted,
 * even when they look like a well-formed `scheme://...` URI. Only plain
 * `scheme://authority/...` URIs are allowed; `javascript:`, `vbscript:`,
 * `data:`, `blob:` and `file:` are rejected case-insensitively, including when
 * the scheme was percent-encoded once.
 */

/**
 * RFC 8252 / Google 风格的 OOB（Out-of-Band）回调占位符：授权完成后页面直接显示
 * 授权码，由用户手动带回客户端。它不是一个可跳转的 URL，所以单独放行。
 */
export const OOB_REDIRECT_URI = "urn:ietf:wg:oauth:2.0:oob";

export const isOobRedirectUri = (value: string): boolean =>
	value.trim().toLowerCase() === OOB_REDIRECT_URI;

const ABSOLUTE_URI_PATTERN =
	/^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]+)(?:[/?][^#]*)?$/u;

const SCHEME_PATTERN = /^\s*([A-Za-z][A-Za-z0-9+.-]*):/u;

/** Schemes that can execute script or touch local resources. */
export const UNSAFE_REDIRECT_SCHEMES: ReadonlySet<string> = new Set([
	"javascript",
	"vbscript",
	"data",
	"blob",
	"file",
	// Blocked by the dashboard as well; keep both allow-lists identical.
	"about",
]);

/** Decodes once for scheme inspection; malformed escapes keep the raw value. */
export const decodeUriOnce = (value: string): string => {
	try {
		return decodeURIComponent(value);
	} catch {
		return value;
	}
};

const schemeOf = (value: string): string | null => {
	const match = SCHEME_PATTERN.exec(value);
	return match ? (match[1] ?? "").toLowerCase() : null;
};

/** True when the raw or once-decoded scheme is on the unsafe list. */
export const isUnsafeRedirectScheme = (value: string): boolean => {
	const rawScheme = schemeOf(value);
	if (rawScheme !== null && UNSAFE_REDIRECT_SCHEMES.has(rawScheme))
		return true;
	const decodedScheme = schemeOf(decodeUriOnce(value));
	return (
		decodedScheme !== null && UNSAFE_REDIRECT_SCHEMES.has(decodedScheme)
	);
};

export const isSafeRedirectUri = (value: string): boolean => {
	if (isOobRedirectUri(value)) return true;
	if (/\s/u.test(value) || value.includes("#")) return false;
	if (isUnsafeRedirectScheme(value)) return false;
	const match = ABSOLUTE_URI_PATTERN.exec(value);
	if (!match) return false;
	const authority = match[2] ?? "";
	return authority.length > 0 && !authority.includes("@");
};
