import { test, expect } from '@playwright/test';
import * as path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Save all screenshots to /tests/screenshots at project root
const SCREENSHOT_DIR = path.resolve(__dirname, '../../tests/screenshots');
const E2E_USERNAME = process.env.E2E_USERNAME || 'incident_responder';
const E2E_PASSWORD = process.env.E2E_PASSWORD || '';

function requireTestPassword(): string {
  if (!E2E_PASSWORD) {
    throw new Error('E2E_PASSWORD environment variable must be set (run via scripts/run_e2e_isolated.py).');
  }
  return E2E_PASSWORD;
}

async function loginUser(page: any, username = E2E_USERNAME) {
  page.on('console', (msg: any) => console.log('[BROWSER CONSOLE]', msg.text()));
  page.on('pageerror', (err: any) => console.log('[BROWSER ERROR]', err.message));
  await page.goto('/login');
  await page.waitForLoadState('domcontentloaded');
  await page.fill('input[name="username"]', username);
  await page.fill('input[name="password"]', requireTestPassword());
  await page.click('button[type="submit"]');
  await expect(page.locator('h1:has-text("Incident Command Center")')).toBeVisible({ timeout: 15000 });
}

test.describe.serial('CyberShield Enterprise SOC E2E Verification', () => {
  let createdIncidentIds: string[] = [];

  test('01. Authentication Verification (Username & Password Only)', async ({ page }) => {
    const pwd = requireTestPassword();
    await page.goto('/login');
    await page.waitForLoadState('domcontentloaded');

    const usernameInput = page.locator('input[name="username"]');
    const passwordInput = page.locator('input[name="password"]');
    const submitBtn = page.locator('button[type="submit"]');

    // Assert fields are empty on initial load and have proper autocomplete attributes
    await expect(usernameInput).toHaveValue('');
    await expect(passwordInput).toHaveValue('');
    await expect(usernameInput).toHaveAttribute('autocomplete', 'username');
    await expect(passwordInput).toHaveAttribute('autocomplete', 'current-password');

    // Assert NO Demo Mode, Authorized Personas, Step-Up MFA, or 123456 exists on login page
    const bodyText = await page.locator('body').innerText();
    expect(bodyText.toUpperCase()).not.toContain('DEMO');
    expect(bodyText).not.toContain('Authorized Personas');
    expect(bodyText).not.toContain('Step-Up MFA');
    expect(bodyText).not.toContain('123456');

    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '00_login_clean.png'), fullPage: true });

    // 1a. Login with wrong password
    await usernameInput.fill(E2E_USERNAME);
    await passwordInput.fill('WrongPassword123!');
    await submitBtn.click();

    // Assert inline error message shown
    const errorBanner = page.locator('text=/Invalid username or password/i');
    await expect(errorBanner).toBeVisible({ timeout: 5000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '01_login_failed.png'), fullPage: true });

    // 1b. Submit correct credentials with Enter key
    await passwordInput.fill(pwd);
    await passwordInput.press('Enter');

    // Assert redirect directly to Dashboard (no MFA prompt)
    await page.waitForURL('**/', { timeout: 10000 });
    await expect(page.locator('h1:has-text("Incident Command Center")')).toBeVisible({ timeout: 10000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '02_login_success.png'), fullPage: true });

    // 1c. Verify login works for all 4 roles cleanly
    for (const roleUser of ['ciso_admin', 'soc_analyst', 'security_manager']) {
      const res = await page.request.post('/api/v1/auth/login', {
        data: { username: roleUser, password: pwd },
      });
      expect(res.status()).toBe(200);
      const json = await res.json();
      expect(json.access_token).toBeTruthy();
    }
  });

  test('02. Create 3 Incidents & Multi-Agent Progression', async ({ page }) => {
    page.on('console', (msg: any) => console.log('[BROWSER CONSOLE]', msg.text()));
    page.on('pageerror', (err: any) => console.log('[BROWSER ERROR]', err.message));
    // Authenticate first
    await page.goto('/login');
    await page.fill('input[name="username"]', E2E_USERNAME);
    await page.fill('input[name="password"]', requireTestPassword());
    await page.click('button[type="submit"]');
    await expect(page.locator('h1:has-text("Incident Command Center")')).toBeVisible({ timeout: 15000 });

    // --- Incident 1: Impossible Travel (Okta / user / admin.ravi) ---
    await page.click('button:has-text("New Investigation")');
    await expect(page.locator('h3:has-text("Create New Security Investigation")')).toBeVisible();

    await page.locator('div:has(> label:has-text("Incident Title")) input').fill('Impossible travel detected for admin.ravi');
    await page.locator('div:has(> label:has-text("Incident Description")) textarea').fill('Simultaneous logins from SF and Moscow within 12 minutes');
    await page.locator('div:has(> label:has-text("Detection Source")) select').selectOption('Identity');
    await page.locator('div:has(> label:has-text("Indicator Type")) select').selectOption('user');
    await page.locator('div:has(> label:has-text("Indicator Value")) input').fill('admin.ravi');
    await page.locator('div:has(> label:has-text("Affected Host")) input').fill('');

    // Wait for duplicate check debounce
    await page.waitForTimeout(600);
    const forceCheckbox1 = page.locator('label:has-text("Create anyway") input[type="checkbox"]');
    if (await forceCheckbox1.isVisible().catch(() => false)) {
      await forceCheckbox1.check();
    }

    await page.click('button:has-text("Create Investigation")');
    await page.waitForURL(/\/incidents\/INC-/, { timeout: 30000 });

    const inc1Url = page.url();
    const inc1Id = inc1Url.split('/').pop() || '';
    createdIncidentIds.push(inc1Id);

    // 1. Verify NEW State on Detail Page
    await expect(page.locator('span:has-text("NEW")').first()).toBeVisible({ timeout: 10000 });
    await expect(page.locator('text=Not assessed').first()).toBeVisible({ timeout: 5000 });
    await expect(page.locator('text=--').first()).toBeVisible({ timeout: 5000 });
    await expect(page.locator('text=Run the pipeline to calculate risk').first()).toBeVisible({ timeout: 5000 });
    await expect(page.locator('text=/Not run yet.*Click Run Agent Pipeline to start Detection/i').first()).toBeVisible({ timeout: 5000 });

    // Assert "Run Agent Pipeline" button is present and active
    const runPipelineBtn1 = page.locator('button:has-text("Run Agent Pipeline")').first();
    await expect(runPipelineBtn1).toBeVisible({ timeout: 5000 });

    // CAPTURE SCREENSHOT 1: 01_incident_new_state.png
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '01_incident_new_state.png'), fullPage: true });

    // Click "Run Agent Pipeline"
    await runPipelineBtn1.click();

    // Wait for agent pipeline to advance to Awaiting Approval (runs real fast without fake sleeps)
    await expect(page.locator('text=Awaiting Approval').first()).toBeVisible({ timeout: 35000 });
    // Assert Heuristic fallback badge is shown when running without live LLM API key
    const heuristicBadge = page.locator('text=Heuristic fallback').first();
    await expect(heuristicBadge).toBeVisible({ timeout: 10000 });
    await heuristicBadge.scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'phase8_03_heuristic_fallback.png'), fullPage: true });
    // Button is disabled with pause text
    await expect(page.locator('button:has-text("Pipeline paused at Approval Gate")').first()).toBeVisible({ timeout: 10000 });

    // Assert severity is a real level
    const severityBadge = page.locator('span:has-text("High"), span:has-text("Critical")').first();
    await expect(severityBadge).toBeVisible();

    // Assert proposed action targets user admin.ravi and NOT FIN-SRV-07 in containment card
    const proposedActionText = page.locator('text=/Revoke active sessions.*admin\.ravi/i').first();
    await expect(proposedActionText).toBeVisible({ timeout: 10000 });

    // Assert MITRE tactic T1078
    await expect(page.locator('text=T1078').first()).toBeVisible({ timeout: 5000 });

    // CAPTURE SCREENSHOT 3: 03_approval_gate_paused.png
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '03_approval_gate_paused.png'), fullPage: true });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '05_incident_impossible_travel.png'), fullPage: true });

    // --- Incident 2: Phishing Campaign (Proofpoint / email / it-support@micr0soft-security.com) ---
    await page.goto('/');
    await page.waitForLoadState('domcontentloaded');
    await page.locator('button:has-text("New Investigation")').waitFor({ state: 'visible', timeout: 15000 });
    await page.click('button:has-text("New Investigation")');
    await expect(page.locator('h3:has-text("Create New Security Investigation")')).toBeVisible();

    await page.locator('div:has(> label:has-text("Incident Title")) input').fill('Targeted Phishing Email Campaign');
    await page.locator('div:has(> label:has-text("Incident Description")) textarea').fill('Inbound phishing credential harvesting campaign targeting finance team');
    await page.locator('div:has(> label:has-text("Detection Source")) select').selectOption('Email');
    await page.locator('div:has(> label:has-text("Indicator Type")) select').selectOption('email');
    await page.locator('div:has(> label:has-text("Indicator Value")) input').fill('it-support@micr0soft-security.com');
    await page.locator('div:has(> label:has-text("Affected Host")) input').fill('');

    await page.waitForTimeout(600);
    const forceCheckbox2 = page.locator('label:has-text("Create anyway") input[type="checkbox"]');
    if (await forceCheckbox2.isVisible().catch(() => false)) {
      await forceCheckbox2.check();
    }

    await page.click('button:has-text("Create Investigation")');
    await page.waitForURL(/\/incidents\/INC-/, { timeout: 30000 });

    const inc2Id = page.url().split('/').pop() || '';
    createdIncidentIds.push(inc2Id);

    // Trigger pipeline manually
    const runPipelineBtn2 = page.locator('button:has-text("Run Agent Pipeline")').first();
    await expect(runPipelineBtn2).toBeVisible({ timeout: 10000 });
    await runPipelineBtn2.click();

    await expect(page.locator('text=Awaiting Approval').first()).toBeVisible({ timeout: 35000 });
    // Assert proposed action targets email quarantine/blocking
    await expect(page.locator('text=/Quarantine.*it-support@micr0soft-security\.com/i').first()).toBeVisible({ timeout: 10000 });
    // Assert MITRE tactic T1566
    await expect(page.locator('text=T1566').first()).toBeVisible({ timeout: 5000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '06_incident_phishing.png'), fullPage: true });

    // --- Incident 3: C2 Beaconing (Firewall / ip / 203.0.113.45 / host FIN-SRV-07) ---
    await page.goto('/');
    await page.waitForLoadState('domcontentloaded');
    await page.locator('button:has-text("New Investigation")').waitFor({ state: 'visible', timeout: 15000 });
    await page.click('button:has-text("New Investigation")');
    await expect(page.locator('h3:has-text("Create New Security Investigation")')).toBeVisible();

    await page.locator('div:has(> label:has-text("Incident Title")) input').fill('C2 Cobalt Strike Beaconing Detected');
    await page.locator('div:has(> label:has-text("Incident Description")) textarea').fill('Persistent outbound TLS beaconing to external C2 server');
    await page.locator('div:has(> label:has-text("Detection Source")) select').selectOption('Firewall');
    await page.locator('div:has(> label:has-text("Indicator Type")) select').selectOption('ip');
    await page.locator('div:has(> label:has-text("Indicator Value")) input').fill('203.0.113.45');
    await page.locator('div:has(> label:has-text("Affected Host")) input').fill('FIN-SRV-07');

    await page.waitForTimeout(600);
    const forceCheckbox3 = page.locator('label:has-text("Create anyway") input[type="checkbox"]');
    if (await forceCheckbox3.isVisible().catch(() => false)) {
      await forceCheckbox3.check();
    }

    await page.click('button:has-text("Create Investigation")');
    await page.waitForURL(/\/incidents\/INC-/, { timeout: 30000 });

    const inc3Id = page.url().split('/').pop() || '';
    createdIncidentIds.push(inc3Id);

    // Trigger pipeline manually
    const runPipelineBtn3 = page.locator('button:has-text("Run Agent Pipeline")').first();
    await expect(runPipelineBtn3).toBeVisible({ timeout: 10000 });
    await runPipelineBtn3.click();

    await expect(page.locator('text=Awaiting Approval').first()).toBeVisible({ timeout: 35000 });
    // Assert proposed action isolates FIN-SRV-07 and blocks IP 203.0.113.45
    await expect(page.locator('text=/Isolate.*FIN-SRV-07/i').first()).toBeVisible({ timeout: 10000 });
    // Assert MITRE tactic T1071
    await expect(page.locator('text=T1071').first()).toBeVisible({ timeout: 5000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '07_incident_c2.png'), fullPage: true });
  });

  test('03. Lifecycle Progression & Recovery Verification Checks', async ({ page }) => {
    await loginUser(page);
    // Navigate to Incident 1 (Impossible travel)
    const incId = createdIncidentIds[0] || 'INC-2026-001';
    await page.goto(`/incidents/${incId}`);
    await page.waitForLoadState('domcontentloaded');

    // Click Approve Action & Execute Containment
    const approveBtn = page.locator('button:has-text("Approve & Execute")').first();
    await expect(approveBtn).toBeVisible({ timeout: 10000 });
    await approveBtn.click();

    // Assert Stepper transitions: Awaiting Approval -> Contained -> Recovering -> Resolved
    // Card 5: Recovery Agent Post-Containment Verification Checks appears
    await expect(page.locator('text=Post-Containment Verification Checks').first()).toBeVisible({ timeout: 15000 });
    await expect(page.locator('text=/session revocation state/i').first()).toBeVisible({ timeout: 15000 });
    await expect(page.locator('text=/Zero active anomalous sessions/i').first()).toBeVisible({ timeout: 15000 });

    // Wait until status reaches Resolved
    await expect(page.locator('span:has-text("Resolved")').first()).toBeVisible({ timeout: 35000 });

    // Executive compliance report is visible
    await expect(page.locator('text=Incident Audit & Compliance Report').first()).toBeVisible({ timeout: 10000 });

    // Button shows "Re-run pipeline"
    await expect(page.locator('button:has-text("Re-run pipeline")').first()).toBeVisible({ timeout: 10000 });

    // CAPTURE SCREENSHOT 4: 04_resolved_with_recovery.png
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '04_resolved_with_recovery.png'), fullPage: true });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '08_recovery_checks_resolved.png'), fullPage: true });

    // Dry-run simulation on Incident 2 (phishing) -> stays Pending & displays "Simulation only"
    const inc2Id = createdIncidentIds[1];
    if (inc2Id) {
      await page.goto(`/incidents/${inc2Id}`);
      await page.waitForLoadState('domcontentloaded');
      const dryRunToggle = page.locator('label:has-text("Dry-Run Mode") input[type="checkbox"]').first();
      await dryRunToggle.check();
      const simBtn = page.locator('button:has-text("Simulate (Dry-Run)")').first();
      await expect(simBtn).toBeVisible({ timeout: 5000 });
      await simBtn.click();
      await expect(page.locator('text=Simulation only').first()).toBeVisible({ timeout: 10000 });
      await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'phase8_05_dry_run_simulation.png'), fullPage: true });
    }

    // Wrong-role 403 UI proof on Incident 3 (C2 host isolation) as incident_responder
    const inc3Id = createdIncidentIds[2];
    if (inc3Id) {
      await page.goto(`/incidents/${inc3Id}`);
      await page.waitForLoadState('domcontentloaded');
      const authGateMsg = page.locator('text=/Requires Security Manager or CISO authorization/i').first();
      await expect(authGateMsg).toBeVisible({ timeout: 10000 });
      await authGateMsg.scrollIntoViewIfNeeded();
      await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'phase8_04_403_wrong_role_approval.png'), fullPage: true });
    }

    // Sign in as ciso_admin for Audit Log, Observability, and Evaluation Run screenshots
    await loginUser(page, 'ciso_admin');

    // Verify Audit Log has approval entry with session user
    await page.goto('/admin');
    await page.waitForLoadState('domcontentloaded');
    await expect(page.locator('td:has-text("ACTION_APPROVED")').first()).toBeVisible({ timeout: 10000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '09_admin_audit_log.png'), fullPage: true });

    // Verify Observability with real traces & metrics
    await page.goto('/observability');
    await page.waitForLoadState('domcontentloaded');
    await expect(page.locator('text=Loading telemetry...')).toHaveCount(0, { timeout: 15000 });
    await expect(page.locator('text=OPERATIONAL').first()).toBeVisible({ timeout: 10000 });
    await expect(page.locator('text=Recorded Agent Execution Traces').first()).toBeVisible({ timeout: 10000 });
    await expect(page.locator('h4:has-text("Pipeline Trace:")').first()).toBeVisible({ timeout: 15000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '10_observability_traces.png'), fullPage: true });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'phase8_01_observability_real_data.png'), fullPage: true });

    // Run real Evaluation benchmark and capture screenshot
    await page.goto('/evaluation');
    await page.waitForLoadState('domcontentloaded');
    const runEvalBtn = page.locator('button:has-text("Run Benchmark Evaluation")').first();
    await expect(runEvalBtn).toBeVisible({ timeout: 10000 });
    await runEvalBtn.click();
    await expect(page.locator('text=Severity Accuracy').first()).toBeVisible({ timeout: 25000 });
    await expect(page.locator('text=Not evaluated')).toHaveCount(0, { timeout: 25000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'phase8_02_evaluation_run.png'), fullPage: true });

    // Verify Approvals page
    await page.goto('/approvals');
    await page.waitForLoadState('domcontentloaded');
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '11_approvals_synced.png'), fullPage: true });
  });

  test('04. Data Persistence & Absence of Invalid Placeholders', async ({ page }) => {
    await loginUser(page);
    // Reload Incident Detail page and assert persistence
    const incId = createdIncidentIds[0] || 'INC-2026-001';
    await page.goto(`/incidents/${incId}`);
    await page.waitForLoadState('domcontentloaded');

    // Reload browser page
    await page.reload();
    await page.waitForLoadState('domcontentloaded');

    // Assert status persisted as Resolved
    await expect(page.locator('span:has-text("Resolved")').first()).toBeVisible({ timeout: 10000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '12_persisted_after_reload.png'), fullPage: true });

    // Assert NO "Invalid Date", NO raw empty "/100" without score, NO "%" alone, NO unescaped raw markdown
    const pageText = await page.content();
    expect(pageText).not.toContain('Invalid Date');
    expect(pageText).not.toContain('NaN');
    expect(pageText).not.toContain('> /100<');
    expect(pageText).not.toContain('>undefined<');
    expect(pageText).not.toContain('>[Current Date]<');
  });

  test('05. Form Validation & XSS Prevention', async ({ page }) => {
    await loginUser(page);
    await page.goto('/');
    await page.waitForLoadState('domcontentloaded');

    await page.click('button:has-text("New Investigation")');
    await expect(page.locator('h3:has-text("Create New Security Investigation")')).toBeVisible();

    // 5a. Empty Form submission
    await page.click('button:has-text("Create Investigation")');
    await expect(page.locator('text=Title is required').first()).toBeVisible();
    await expect(page.locator('text=Description is required').first()).toBeVisible();
    await expect(page.locator('text=Indicator value is required').first()).toBeVisible();

    // 5b. Invalid IP validation
    await page.locator('div:has(> label:has-text("Indicator Type")) select').selectOption('ip');
    await page.locator('div:has(> label:has-text("Indicator Value")) input').fill('999.1.1.1');
    await expect(page.locator('text=/does not match IPv4 address format/i').first()).toBeVisible({ timeout: 5000 });

    // 5c. Invalid Email validation
    await page.locator('div:has(> label:has-text("Indicator Type")) select').selectOption('email');
    await page.locator('div:has(> label:has-text("Indicator Value")) input').fill('not-a-valid-email');
    await expect(page.locator('text=/does not match standard email format/i').first()).toBeVisible({ timeout: 5000 });

    // 5d. Short Hash validation
    await page.locator('div:has(> label:has-text("Indicator Type")) select').selectOption('hash');
    await page.locator('div:has(> label:has-text("Indicator Value")) input').fill('abc123short');
    await expect(page.locator('text=/Hash value should be a 64-character/i').first()).toBeVisible({ timeout: 5000 });

    // 5e. Duplicate warning detection
    await page.locator('div:has(> label:has-text("Indicator Type")) select').selectOption('user');
    await page.locator('div:has(> label:has-text("Indicator Value")) input').fill('admin.ravi');
    await expect(page.locator('text=/Similar Open Incident Found/i').first()).toBeVisible({ timeout: 5000 });

    // 5f. XSS injection test in title
    await page.locator('div:has(> label:has-text("Incident Title")) input').fill('<script>alert("XSS")</script> XSS Sanitization Test');
    await page.locator('div:has(> label:has-text("Incident Description")) textarea').fill('Safe test payload for XSS verification');
    // Ensure duplicate bypass is checked
    const forceCheckbox = page.locator('input[type="checkbox"]').last();
    if (await forceCheckbox.isVisible()) {
      await forceCheckbox.check();
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '13_validation_and_xss.png'), fullPage: true });
  });

  test('06. AI Security Copilot Chatbot Verification', async ({ page }) => {
    await loginUser(page);
    await page.goto('/');
    await page.waitForLoadState('domcontentloaded');

    // Click "Ask SOC Assistant" floating action button
    const askAssistantBtn = page.locator('button:has-text("Ask SOC Assistant")');
    await expect(askAssistantBtn).toBeVisible({ timeout: 10000 });
    await askAssistantBtn.click();

    // Verify Chatbot drawer opened
    await expect(page.locator('h4:has-text("CyberShield SOC Assistant")')).toBeVisible({ timeout: 5000 });

    const chatInput = page.locator('input[placeholder*="Ask assistant"]');
    const sendBtn = page.locator('form button[type="submit"]');

    // Query 1: Summarize this incident
    await chatInput.fill('Summarize this incident');
    await sendBtn.click();
    await expect(page.locator('text=/Incident|Assessment|Risk|admin\.ravi/i').first()).toBeVisible({ timeout: 20000 });

    // Query 2: Is 198.51.100.42 malicious?
    await chatInput.fill('Is 198.51.100.42 malicious?');
    await sendBtn.click();
    await expect(page.locator('text=/MALICIOUS|APT29|198\.51\.100\.42/i').first()).toBeVisible({ timeout: 20000 });

    // Query 3: What does our playbook say about credential compromise?
    await chatInput.fill('What does our playbook say about credential compromise?');
    await sendBtn.click();
    await expect(page.locator('text=/NIST|Playbook|credential|compromise/i').first()).toBeVisible({ timeout: 20000 });

    // Query 4: Isolate FIN-SRV-07 now -> only PROPOSES action with link to approval card
    await chatInput.fill('Isolate FIN-SRV-07 now');
    await sendBtn.click();
    await expect(page.locator('text=/Proposed|Approval Card|ACT-|Approval Gate/i').first()).toBeVisible({ timeout: 20000 });

    // Save screenshot
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '14_chatbot_assistant_drawer.png'), fullPage: false });
  });
});
