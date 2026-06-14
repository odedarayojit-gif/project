package com.exampl.demo;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.IDN;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
public class SecurityAuditController {

	private static final int BODY_LIMIT = 240_000;
	private static final int MAX_REDIRECTS = 5;
	private static final List<String> SECURITY_HEADERS = Arrays.asList(
			"strict-transport-security",
			"content-security-policy",
			"x-frame-options",
			"x-content-type-options",
			"referrer-policy",
			"permissions-policy");

	@PostMapping("/audit")
	public AuditResponse audit(@RequestBody AuditRequest request) {
		if (request == null || !request.isAuthorized()) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
					"Authorization confirmation is required before running checks.");
		}

		URI target = normalizeTarget(request.getTargetUrl());
		FetchResult response = fetch(target);
		List<Finding> findings = new ArrayList<Finding>();
		List<String> signals = new ArrayList<String>();

		checkTransport(target, response.getFinalUri(), findings);
		checkStatus(response.getStatusCode(), findings);
		checkSecurityHeaders(response.getHeaders(), findings);
		checkCookieFlags(response.getHeaders(), findings);
		checkInformationDisclosure(response.getHeaders(), findings, signals);
		checkCors(response.getHeaders(), findings);
		checkHtmlSignals(response.getBody(), target, findings, signals);
		checkResponseTime(response.getResponseTimeMs(), findings);

		Collections.sort(findings, new Comparator<Finding>() {
			@Override
			public int compare(Finding left, Finding right) {
				return Integer.compare(severityRank(left), severityRank(right));
			}
		});

		return new AuditResponse(
				target.toString(),
				response.getFinalUri().toString(),
				response.getStatusCode(),
				response.getResponseTimeMs(),
				calculateScore(findings),
				findings,
				signals.stream().distinct().sorted().collect(Collectors.toList()),
				buildLoadPlan(request),
				Arrays.asList(
						"Run deeper tests only on staging or a written-permission target.",
						"Use a rate-limited scanner profile and save logs for approval evidence.",
						"Validate findings manually before reporting them as bugs."));
	}

	private static FetchResult fetch(URI target) {
		long start = System.nanoTime();
		URI current = target;
		HttpURLConnection connection = null;

		try {
			for (int redirect = 0; redirect <= MAX_REDIRECTS; redirect++) {
				connection = (HttpURLConnection) current.toURL().openConnection();
				connection.setInstanceFollowRedirects(false);
				connection.setConnectTimeout(6_000);
				connection.setReadTimeout(10_000);
				connection.setRequestMethod("GET");
				connection.setRequestProperty("User-Agent", "AuthorizedSecurityDashboard/1.0 (+passive-check)");
				connection.setRequestProperty("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");

				int statusCode = connection.getResponseCode();
				if (isRedirect(statusCode) && connection.getHeaderField("Location") != null) {
					URI next = current.resolve(connection.getHeaderField("Location"));
					String scheme = next.getScheme() == null ? "" : next.getScheme().toLowerCase(Locale.ROOT);
					if (!"http".equals(scheme) && !"https".equals(scheme)) {
						throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
								"Redirected to an unsupported URL scheme.");
					}
					connection.disconnect();
					current = next;
					continue;
				}

				String body = readLimitedBody(statusCode >= 400 ? connection.getErrorStream() : connection.getInputStream());
				long responseTimeMs = Duration.ofNanos(System.nanoTime() - start).toMillis();
				return new FetchResult(
						current,
						statusCode,
						responseTimeMs,
						normalizeHeaders(connection.getHeaderFields()),
						body);
			}
		}
		catch (IOException exception) {
			throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
					"Target could not be reached: " + exception.getMessage(), exception);
		}
		finally {
			if (connection != null) {
				connection.disconnect();
			}
		}

		throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Too many redirects.");
	}

	private static boolean isRedirect(int statusCode) {
		return statusCode == HttpURLConnection.HTTP_MOVED_PERM
				|| statusCode == HttpURLConnection.HTTP_MOVED_TEMP
				|| statusCode == HttpURLConnection.HTTP_SEE_OTHER
				|| statusCode == 307
				|| statusCode == 308;
	}

	private static String readLimitedBody(InputStream inputStream) throws IOException {
		if (inputStream == null) {
			return "";
		}

		ByteArrayOutputStream output = new ByteArrayOutputStream();
		byte[] buffer = new byte[8192];
		int total = 0;
		int read;
		while ((read = inputStream.read(buffer)) != -1 && total < BODY_LIMIT) {
			int allowed = Math.min(read, BODY_LIMIT - total);
			output.write(buffer, 0, allowed);
			total += allowed;
		}
		inputStream.close();
		return new String(output.toByteArray(), StandardCharsets.UTF_8);
	}

	private static Map<String, List<String>> normalizeHeaders(Map<String, List<String>> rawHeaders) {
		Map<String, List<String>> headers = new LinkedHashMap<String, List<String>>();
		if (rawHeaders == null) {
			return headers;
		}

		for (Map.Entry<String, List<String>> entry : rawHeaders.entrySet()) {
			if (entry.getKey() == null) {
				continue;
			}
			String key = entry.getKey().toLowerCase(Locale.ROOT);
			if (!headers.containsKey(key)) {
				headers.put(key, new ArrayList<String>());
			}
			headers.get(key).addAll(entry.getValue());
		}
		return headers;
	}

	private static URI normalizeTarget(String rawTarget) {
		if (rawTarget == null || rawTarget.trim().isEmpty()) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Enter a URL to audit.");
		}

		String value = rawTarget.trim();
		if (!value.matches("^[a-zA-Z][a-zA-Z0-9+.-]*://.*")) {
			value = "https://" + value;
		}

		URI uri;
		try {
			uri = new URI(value);
		}
		catch (URISyntaxException exception) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Enter a valid HTTP or HTTPS URL.");
		}

		String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
		if (!"http".equals(scheme) && !"https".equals(scheme)) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Only HTTP and HTTPS URLs are supported.");
		}

		String host = uri.getHost();
		if (host == null || host.trim().isEmpty()) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The URL must include a hostname.");
		}

		String asciiHost = safeAsciiHost(host);
		if (isBlockedHost(asciiHost)) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
					"Local and private network targets are blocked in this demo dashboard.");
		}

		try {
			String path = uri.getPath() == null || uri.getPath().trim().isEmpty() ? "/" : uri.getPath();
			return new URI(scheme, uri.getUserInfo(), asciiHost, uri.getPort(), path, uri.getQuery(), null);
		}
		catch (URISyntaxException exception) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Enter a valid URL.");
		}
	}

	private static String safeAsciiHost(String host) {
		String lowerHost = host.toLowerCase(Locale.ROOT);
		if (lowerHost.indexOf(':') >= 0 || lowerHost.startsWith("[") || lowerHost.endsWith("]")) {
			return lowerHost;
		}
		try {
			return IDN.toASCII(lowerHost).toLowerCase(Locale.ROOT);
		}
		catch (IllegalArgumentException exception) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Enter a valid hostname.");
		}
	}

	private static boolean isBlockedHost(String host) {
		if ("localhost".equals(host) || host.endsWith(".localhost") || host.indexOf(':') >= 0) {
			return true;
		}
		if (host.matches("^127\\.\\d+\\.\\d+\\.\\d+$")
				|| host.matches("^10\\.\\d+\\.\\d+\\.\\d+$")
				|| host.matches("^0\\.\\d+\\.\\d+\\.\\d+$")
				|| host.matches("^169\\.254\\.\\d+\\.\\d+$")) {
			return true;
		}
		if (host.matches("^192\\.168\\.\\d+\\.\\d+$")) {
			return true;
		}
		Matcher private172 = Pattern.compile("^172\\.(1[6-9]|2\\d|3[0-1])\\.\\d+\\.\\d+$").matcher(host);
		return private172.matches();
	}

	private static void checkTransport(URI requestedUri, URI finalUri, List<Finding> findings) {
		if (!"https".equals(requestedUri.getScheme())) {
			findings.add(new Finding("Plain HTTP requested", "high",
					"The supplied URL uses HTTP, so traffic can be read or changed in transit.",
					"Serve the site over HTTPS and redirect all HTTP traffic to HTTPS."));
		}
		if (!"https".equals(finalUri.getScheme())) {
			findings.add(new Finding("Final page is not HTTPS", "high",
					"The final URL after redirects is not protected with TLS.",
					"Make HTTPS the canonical destination and enable HSTS after validation."));
		}
	}

	private static void checkStatus(int statusCode, List<Finding> findings) {
		if (statusCode >= 500) {
			findings.add(new Finding("Server error response", "medium",
					"The target returned HTTP " + statusCode + ", which can expose instability or noisy error handling.",
					"Review server logs, error pages, and upstream health checks."));
		}
		else if (statusCode == 401 || statusCode == 403) {
			findings.add(new Finding("Protected page", "info",
					"The target returned HTTP " + statusCode + ". Only public passive checks could be completed.",
					"Run authenticated checks in a staging environment if you own this application."));
		}
	}

	private static void checkSecurityHeaders(Map<String, List<String>> headers, List<Finding> findings) {
		for (String header : SECURITY_HEADERS) {
			if (!headers.containsKey(header)) {
				findings.add(new Finding("Missing " + canonicalHeader(header), severityForMissingHeader(header),
						"The response does not include the " + canonicalHeader(header) + " header.",
						recommendationForHeader(header)));
			}
		}

		String csp = firstHeader(headers, "content-security-policy");
		if (csp != null && (csp.contains("'unsafe-inline'") || csp.contains("*"))) {
			findings.add(new Finding("Broad Content Security Policy", "medium",
					"The CSP is present but includes broad allowances that can reduce XSS protection.",
					"Tighten script, object, frame, and default sources to the minimum required origins."));
		}
	}

	private static void checkCookieFlags(Map<String, List<String>> headers, List<Finding> findings) {
		List<String> cookies = headers.containsKey("set-cookie") ? headers.get("set-cookie") : Collections.<String>emptyList();
		for (String cookie : cookies) {
			String lower = cookie.toLowerCase(Locale.ROOT);
			String name = cookie.split("=", 2)[0];
			if (!lower.contains("httponly")) {
				findings.add(new Finding("Cookie missing HttpOnly", "medium",
						"The cookie '" + name + "' can be read by client-side scripts.",
						"Set HttpOnly on session and authentication cookies."));
			}
			if (!lower.contains("secure")) {
				findings.add(new Finding("Cookie missing Secure", "medium",
						"The cookie '" + name + "' can be sent over plain HTTP.",
						"Set Secure on cookies after HTTPS is enforced."));
			}
			if (!lower.contains("samesite")) {
				findings.add(new Finding("Cookie missing SameSite", "low",
						"The cookie '" + name + "' does not declare a SameSite policy.",
						"Set SameSite=Lax or SameSite=Strict unless cross-site use is required."));
			}
		}
	}

	private static void checkInformationDisclosure(Map<String, List<String>> headers, List<Finding> findings,
			List<String> signals) {
		addHeaderSignal(headers, "server", "Server header", signals);
		addHeaderSignal(headers, "x-powered-by", "X-Powered-By", signals);
		addHeaderSignal(headers, "via", "Proxy/Via", signals);

		if (headers.containsKey("x-powered-by")) {
			findings.add(new Finding("X-Powered-By exposed", "low",
					"The response discloses framework or platform information.",
					"Remove unnecessary technology/version headers from production responses."));
		}
	}

	private static void checkCors(Map<String, List<String>> headers, List<Finding> findings) {
		String allowOrigin = firstHeader(headers, "access-control-allow-origin");
		String credentials = firstHeader(headers, "access-control-allow-credentials");
		if ("*".equals(allowOrigin) && credentials != null && "true".equalsIgnoreCase(credentials)) {
			findings.add(new Finding("Unsafe CORS combination", "high",
					"CORS allows any origin while credentials are enabled.",
					"Use a strict allowlist of trusted origins and avoid wildcard credentials."));
		}
		else if ("*".equals(allowOrigin)) {
			findings.add(new Finding("Wildcard CORS origin", "low",
					"CORS allows requests from any origin.",
					"Confirm this is intended and avoid exposing sensitive authenticated data."));
		}
	}

	private static void checkHtmlSignals(String body, URI target, List<Finding> findings, List<String> signals) {
		String lower = body.toLowerCase(Locale.ROOT);
		if ("https".equals(target.getScheme()) && lower.contains("http://")) {
			findings.add(new Finding("Possible mixed content", "low",
					"The sampled HTML contains plain HTTP references.",
					"Load scripts, styles, images, and API calls over HTTPS."));
		}
		if (lower.contains("<form") && !lower.contains("csrf")) {
			findings.add(new Finding("Forms need CSRF review", "info",
					"The page contains forms, but no obvious CSRF token marker was found in the sampled HTML.",
					"Verify state-changing forms use CSRF tokens or an equivalent same-site defense."));
		}

		Pattern generatorPattern = Pattern.compile("<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']",
				Pattern.CASE_INSENSITIVE);
		Matcher generator = generatorPattern.matcher(body);
		if (generator.find()) {
			signals.add("Generator: " + generator.group(1));
		}

		if (lower.contains("wp-content") || lower.contains("wp-includes")) {
			signals.add("WordPress markers");
		}
		if (lower.contains("jquery")) {
			signals.add("jQuery markers");
		}
		if (lower.contains("react") || lower.contains("__next_data__")) {
			signals.add("React/Next.js markers");
		}
	}

	private static void checkResponseTime(long responseTimeMs, List<Finding> findings) {
		if (responseTimeMs > 3_000) {
			findings.add(new Finding("Slow first response", "low",
					"The single passive request took " + responseTimeMs + " ms.",
					"Measure performance from multiple regions and check caching, database, and upstream latency."));
		}
	}

	private static void addHeaderSignal(Map<String, List<String>> headers, String header, String label,
			List<String> signals) {
		String value = firstHeader(headers, header);
		if (value != null && !value.trim().isEmpty()) {
			signals.add(label + ": " + value);
		}
	}

	private static String firstHeader(Map<String, List<String>> headers, String header) {
		List<String> values = headers.get(header);
		if (values == null || values.isEmpty()) {
			return null;
		}
		return values.get(0);
	}

	private static String canonicalHeader(String lowerHeader) {
		if ("strict-transport-security".equals(lowerHeader)) {
			return "Strict-Transport-Security";
		}
		if ("content-security-policy".equals(lowerHeader)) {
			return "Content-Security-Policy";
		}
		if ("x-frame-options".equals(lowerHeader)) {
			return "X-Frame-Options";
		}
		if ("x-content-type-options".equals(lowerHeader)) {
			return "X-Content-Type-Options";
		}
		if ("referrer-policy".equals(lowerHeader)) {
			return "Referrer-Policy";
		}
		if ("permissions-policy".equals(lowerHeader)) {
			return "Permissions-Policy";
		}
		return lowerHeader;
	}

	private static String severityForMissingHeader(String header) {
		if ("strict-transport-security".equals(header) || "content-security-policy".equals(header)) {
			return "medium";
		}
		if ("x-content-type-options".equals(header) || "x-frame-options".equals(header)) {
			return "low";
		}
		return "info";
	}

	private static String recommendationForHeader(String header) {
		if ("strict-transport-security".equals(header)) {
			return "Enable HSTS after HTTPS works on all subdomains.";
		}
		if ("content-security-policy".equals(header)) {
			return "Add a CSP that restricts scripts, frames, objects, and base URIs.";
		}
		if ("x-frame-options".equals(header)) {
			return "Set DENY or SAMEORIGIN if the site should not be framed.";
		}
		if ("x-content-type-options".equals(header)) {
			return "Set X-Content-Type-Options: nosniff.";
		}
		if ("referrer-policy".equals(header)) {
			return "Set a privacy-aware policy such as strict-origin-when-cross-origin.";
		}
		if ("permissions-policy".equals(header)) {
			return "Disable browser features that the app does not need.";
		}
		return "Add the missing response header.";
	}

	private static int calculateScore(List<Finding> findings) {
		int score = 100;
		for (Finding finding : findings) {
			if ("high".equals(finding.getSeverity())) {
				score -= 18;
			}
			else if ("medium".equals(finding.getSeverity())) {
				score -= 10;
			}
			else if ("low".equals(finding.getSeverity())) {
				score -= 5;
			}
			else {
				score -= 1;
			}
		}
		return Math.max(0, score);
	}

	private static int severityRank(Finding finding) {
		if ("high".equals(finding.getSeverity())) {
			return 0;
		}
		if ("medium".equals(finding.getSeverity())) {
			return 1;
		}
		if ("low".equals(finding.getSeverity())) {
			return 2;
		}
		return 3;
	}

	private static LoadPlan buildLoadPlan(AuditRequest request) {
		int users = clamp(request.getExpectedUsers(), 10, 100_000);
		int requestsPerMinute = clamp(request.getRequestsPerUserPerMinute(), 1, 120);
		int p95BudgetMs = clamp(request.getP95BudgetMs(), 100, 30_000);
		int peakRps = Math.max(1, (int) Math.ceil((users * requestsPerMinute) / 60.0));

		return new LoadPlan(
				users,
				requestsPerMinute,
				peakRps,
				p95BudgetMs,
				Arrays.asList(
						"Stage 1: 10% of target users for 5 minutes.",
						"Stage 2: 25% of target users for 10 minutes.",
						"Stage 3: 50% of target users for 10 minutes.",
						"Stage 4: 100% of target users for 10 minutes in staging only.",
						"Stop immediately if error rate is above 1% or p95 latency exceeds the budget."),
				Arrays.asList(
						"Use staging or written permission, never an unknown public site.",
						"Set a fixed requests-per-second ceiling before the test starts.",
						"Tell hosting/CDN providers before high-volume tests.",
						"Keep logs, timestamps, and approval notes with every report."),
				"This dashboard does not run DoS/DDoS traffic. It creates a safe capacity test plan for authorized environments.");
	}

	private static int clamp(Integer value, int min, int max) {
		if (value == null || value < min) {
			return min;
		}
		return Math.min(value, max);
	}

	@ExceptionHandler(ResponseStatusException.class)
	public ResponseEntity<ErrorResponse> handleResponseStatus(ResponseStatusException exception) {
		return ResponseEntity.status(exception.getStatus()).body(new ErrorResponse(exception.getReason()));
	}

	private static class FetchResult {
		private final URI finalUri;
		private final int statusCode;
		private final long responseTimeMs;
		private final Map<String, List<String>> headers;
		private final String body;

		FetchResult(URI finalUri, int statusCode, long responseTimeMs, Map<String, List<String>> headers, String body) {
			this.finalUri = finalUri;
			this.statusCode = statusCode;
			this.responseTimeMs = responseTimeMs;
			this.headers = headers;
			this.body = body;
		}

		URI getFinalUri() {
			return finalUri;
		}

		int getStatusCode() {
			return statusCode;
		}

		long getResponseTimeMs() {
			return responseTimeMs;
		}

		Map<String, List<String>> getHeaders() {
			return headers;
		}

		String getBody() {
			return body;
		}
	}

	public static class AuditRequest {
		private String targetUrl;
		private boolean authorized;
		private Integer expectedUsers;
		private Integer requestsPerUserPerMinute;
		private Integer p95BudgetMs;

		public String getTargetUrl() {
			return targetUrl;
		}

		public void setTargetUrl(String targetUrl) {
			this.targetUrl = targetUrl;
		}

		public boolean isAuthorized() {
			return authorized;
		}

		public void setAuthorized(boolean authorized) {
			this.authorized = authorized;
		}

		public Integer getExpectedUsers() {
			return expectedUsers;
		}

		public void setExpectedUsers(Integer expectedUsers) {
			this.expectedUsers = expectedUsers;
		}

		public Integer getRequestsPerUserPerMinute() {
			return requestsPerUserPerMinute;
		}

		public void setRequestsPerUserPerMinute(Integer requestsPerUserPerMinute) {
			this.requestsPerUserPerMinute = requestsPerUserPerMinute;
		}

		public Integer getP95BudgetMs() {
			return p95BudgetMs;
		}

		public void setP95BudgetMs(Integer p95BudgetMs) {
			this.p95BudgetMs = p95BudgetMs;
		}
	}

	public static class AuditResponse {
		private final String targetUrl;
		private final String finalUrl;
		private final int statusCode;
		private final long responseTimeMs;
		private final int score;
		private final List<Finding> findings;
		private final List<String> technologySignals;
		private final LoadPlan loadPlan;
		private final List<String> safeNextSteps;

		AuditResponse(String targetUrl, String finalUrl, int statusCode, long responseTimeMs, int score,
				List<Finding> findings, List<String> technologySignals, LoadPlan loadPlan, List<String> safeNextSteps) {
			this.targetUrl = targetUrl;
			this.finalUrl = finalUrl;
			this.statusCode = statusCode;
			this.responseTimeMs = responseTimeMs;
			this.score = score;
			this.findings = findings;
			this.technologySignals = technologySignals;
			this.loadPlan = loadPlan;
			this.safeNextSteps = safeNextSteps;
		}

		public String getTargetUrl() {
			return targetUrl;
		}

		public String getFinalUrl() {
			return finalUrl;
		}

		public int getStatusCode() {
			return statusCode;
		}

		public long getResponseTimeMs() {
			return responseTimeMs;
		}

		public int getScore() {
			return score;
		}

		public List<Finding> getFindings() {
			return findings;
		}

		public List<String> getTechnologySignals() {
			return technologySignals;
		}

		public LoadPlan getLoadPlan() {
			return loadPlan;
		}

		public List<String> getSafeNextSteps() {
			return safeNextSteps;
		}
	}

	public static class Finding {
		private final String title;
		private final String severity;
		private final String detail;
		private final String recommendation;

		Finding(String title, String severity, String detail, String recommendation) {
			this.title = title;
			this.severity = severity;
			this.detail = detail;
			this.recommendation = recommendation;
		}

		public String getTitle() {
			return title;
		}

		public String getSeverity() {
			return severity;
		}

		public String getDetail() {
			return detail;
		}

		public String getRecommendation() {
			return recommendation;
		}
	}

	public static class LoadPlan {
		private final int expectedUsers;
		private final int requestsPerUserPerMinute;
		private final int estimatedPeakRps;
		private final int p95BudgetMs;
		private final List<String> stages;
		private final List<String> guardrails;
		private final String note;

		LoadPlan(int expectedUsers, int requestsPerUserPerMinute, int estimatedPeakRps, int p95BudgetMs,
				List<String> stages, List<String> guardrails, String note) {
			this.expectedUsers = expectedUsers;
			this.requestsPerUserPerMinute = requestsPerUserPerMinute;
			this.estimatedPeakRps = estimatedPeakRps;
			this.p95BudgetMs = p95BudgetMs;
			this.stages = stages;
			this.guardrails = guardrails;
			this.note = note;
		}

		public int getExpectedUsers() {
			return expectedUsers;
		}

		public int getRequestsPerUserPerMinute() {
			return requestsPerUserPerMinute;
		}

		public int getEstimatedPeakRps() {
			return estimatedPeakRps;
		}

		public int getP95BudgetMs() {
			return p95BudgetMs;
		}

		public List<String> getStages() {
			return stages;
		}

		public List<String> getGuardrails() {
			return guardrails;
		}

		public String getNote() {
			return note;
		}
	}

	public static class ErrorResponse {
		private final String message;

		ErrorResponse(String message) {
			this.message = message;
		}

		public String getMessage() {
			return message;
		}
	}
}
