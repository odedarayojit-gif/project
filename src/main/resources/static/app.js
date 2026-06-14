const form = document.querySelector("#auditForm");
const clearButton = document.querySelector("#clearButton");
const serviceStatus = document.querySelector("#serviceStatus");
const summaryText = document.querySelector("#summaryText");
const scoreRing = document.querySelector("#scoreRing");
const scoreValue = document.querySelector("#scoreValue");
const statusCode = document.querySelector("#statusCode");
const responseTime = document.querySelector("#responseTime");
const peakRps = document.querySelector("#peakRps");
const findingsList = document.querySelector("#findingsList");
const loadPlan = document.querySelector("#loadPlan");
const signalsList = document.querySelector("#signalsList");

form.addEventListener("submit", async (event) => {
	event.preventDefault();
	setLoading(true);
	clearError();

	const payload = {
		targetUrl: form.targetUrl.value,
		authorized: form.authorized.checked,
		expectedUsers: Number(form.expectedUsers.value),
		requestsPerUserPerMinute: Number(form.requestsPerUserPerMinute.value),
		p95BudgetMs: Number(form.p95BudgetMs.value)
	};

	try {
		const response = await fetch("/api/audit", {
			method: "POST",
			headers: {
				"Content-Type": "application/json"
			},
			body: JSON.stringify(payload)
		});

		const result = await response.json();
		if (!response.ok) {
			throw new Error(result.message || "Audit failed.");
		}

		renderResult(result);
		serviceStatus.textContent = "Complete";
	}
	catch (error) {
		serviceStatus.textContent = "Needs attention";
		summaryText.textContent = error.message;
		findingsList.innerHTML = `<div class="empty-state">${escapeHtml(error.message)}</div>`;
	}
	finally {
		setLoading(false);
	}
});

clearButton.addEventListener("click", () => {
	form.reset();
	form.expectedUsers.value = 500;
	form.requestsPerUserPerMinute.value = 6;
	form.p95BudgetMs.value = 800;
	serviceStatus.textContent = "Ready";
	summaryText.textContent = "Paste an authorized URL to start.";
	scoreValue.textContent = "--";
	scoreRing.style.setProperty("--score", "0%");
	statusCode.textContent = "--";
	responseTime.textContent = "--";
	peakRps.textContent = "--";
	findingsList.innerHTML = `<div class="empty-state">No audit has been run yet.</div>`;
	loadPlan.innerHTML = `<div class="empty-state">Capacity plan will appear with the audit result.</div>`;
	signalsList.innerHTML = `<span class="muted">No signals yet.</span>`;
});

function renderResult(result) {
	summaryText.textContent = `${result.finalUrl} checked with passive requests only.`;
	scoreValue.textContent = result.score;
	scoreRing.style.setProperty("--score", `${result.score}%`);
	statusCode.textContent = result.statusCode;
	responseTime.textContent = `${result.responseTimeMs} ms`;
	peakRps.textContent = `${result.loadPlan.estimatedPeakRps} rps`;

	renderFindings(result.findings);
	renderLoadPlan(result.loadPlan, result.safeNextSteps);
	renderSignals(result.technologySignals);
}

function renderFindings(findings) {
	if (!findings.length) {
		findingsList.innerHTML = `<div class="empty-state">No obvious issues found in the passive checks.</div>`;
		return;
	}

	findingsList.innerHTML = findings.map((finding) => `
		<article class="finding ${escapeHtml(finding.severity)}">
			<div class="finding-title">
				<span>${escapeHtml(finding.title)}</span>
				<span class="severity">${escapeHtml(finding.severity)}</span>
			</div>
			<p>${escapeHtml(finding.detail)}</p>
			<small>${escapeHtml(finding.recommendation)}</small>
		</article>
	`).join("");
}

function renderLoadPlan(plan, nextSteps) {
	loadPlan.innerHTML = `
		<div class="plan-stat">
			<div><span>Users</span><strong>${plan.expectedUsers}</strong></div>
			<div><span>Requests/user/min</span><strong>${plan.requestsPerUserPerMinute}</strong></div>
			<div><span>Peak estimate</span><strong>${plan.estimatedPeakRps} rps</strong></div>
		</div>
		<ol class="plain-list">
			${plan.stages.map((stage) => `<li>${escapeHtml(stage)}</li>`).join("")}
		</ol>
		<ul class="plain-list">
			${plan.guardrails.concat(nextSteps).map((item) => `<li>${escapeHtml(item)}</li>`).join("")}
		</ul>
		<p class="muted">${escapeHtml(plan.note)}</p>
	`;
}

function renderSignals(signals) {
	if (!signals.length) {
		signalsList.innerHTML = `<span class="muted">No technology signals found.</span>`;
		return;
	}
	signalsList.innerHTML = signals.map((signal) => `<span>${escapeHtml(signal)}</span>`).join("");
}

function setLoading(isLoading) {
	const submitButton = form.querySelector("button[type='submit']");
	submitButton.disabled = isLoading;
	submitButton.textContent = isLoading ? "Checking..." : "Run passive audit";
	serviceStatus.textContent = isLoading ? "Running" : serviceStatus.textContent;
}

function clearError() {
	if (summaryText.textContent === "Audit failed.") {
		summaryText.textContent = "";
	}
}

function escapeHtml(value) {
	return String(value)
		.replaceAll("&", "&amp;")
		.replaceAll("<", "&lt;")
		.replaceAll(">", "&gt;")
		.replaceAll('"', "&quot;")
		.replaceAll("'", "&#039;");
}
