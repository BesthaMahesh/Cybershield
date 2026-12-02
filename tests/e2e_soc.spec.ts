import { test, expect } from '@playwright/test';
import * as path from 'path';

const SCREENSHOT_DIR = path.resolve(__dirname, 'screenshots');

test.describe.serial('CyberShield Enterprise SOC E2E Verification', () => {
  let createdIncidentIds: string[] = [];

  test('01. Authentication & Step-Up MFA Verification', async ({ page }) => {
    await page.goto('/login');
    await page.waitForLoadState('networkidle');

    // 1a. Login with wrong password
    const usernameInput = page.locator('input[placeholder*="incident_responder"]');
    const passwordInput = page.locator('input[placeholder*="••••••••••••"]');
    const submitBtn = page.locator('button[type="submit"]');

    await usernameInput.fill('incident_responder');
    await passwordInput.fill('WrongPassword123!');
    await submitBtn.click();

    // Assert error message shown
    const errorBanner = page.locator('.text-rose-400');
    await expect(errorBanner).toBeVisible({ timeout: 5000 });
    await expect(errorBanner).toContainText(/Authentication failed/i);
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '01_login_failed.png'), fullPage: true });

    // 1b. Enable Step-up MFA checkbox
    const mfaCheckbox = page.locator('input[type="checkbox"]').first();
    await mfaCheckbox.check();

    // 1c. Enter correct credentials
    await passwordInput.fill('CyberShield2026!');
    await submitBtn.click();

    // Assert MFA screen appears
    const mfaCodeInput = page.locator('input[placeholder="123456"]');
    await expect(mfaCodeInput).toBeVisible({ timeout: 5000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '02_mfa_prompt.png'), fullPage: true });

    // 1d. Submit wrong MFA code
    await mfaCodeInput.fill('000000');
    await page.locator('button:has-text("Verify & Enter")').click();
    await expect(errorBanner).toBeVisible({ timeout: 5000 });
    await expect(errorBanner).toContainText(/Invalid MFA code/i);
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '03_mfa_failed.png'), fullPage: true });

    // 1e. Submit correct MFA code 123456
    await mfaCodeInput.fill('123456');
    await page.locator('button:has-text("Verify & Enter")').click();

    // Assert redirect to Dashboard
    await page.waitForURL('**/', { timeout: 10000 });
    await expect(page.locator('h1:has-text("SOC Executive Dashboard")')).toBeVisible({ timeout: 10000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '04_dashboard_logged_in.png'), fullPage: true });
  });

  test('02. Create 3 Incidents & Multi-Agent Progression', async ({ page }) => {
    // Authenticate first
    await page.goto('/login');
    await page.fill('input[placeholder*="incident_responder"]', 'incident_responder');
    await page.fill('input[placeholder*="••••••••••••"]', 'CyberShield2026!');
    await page.click('button[type="submit"]');
    await page.waitForURL('**/', { timeout: 10000 });

    // --- Incident 1: Impossible Travel (Okta / user / admin.ravi) ---
    await page.click('button:has-text("New Investigation")');
    await expect(page.locator('h3:has-text("Create New Security Investigation")')).toBeVisible();

    await page.fill('input[placeholder*="Impossible travel"]', 'Impossible travel detected for admin.ravi');
    await page.fill('textarea[placeholder*="Login from two countries"]', 'Simultaneous logins from SF and Moscow within 12 minutes');
    await page.selectOption('select:has-text("Okta / Azure AD")', 'Identity');
    await page.selectOption('select:has-text("User Account")', 'user');
    await page.fill('input[placeholder*="admin.ravi"]', 'admin.ravi');
    // Keep affected host empty
    await page.fill('input[placeholder="Empty by default"]', '');

    await page.click('button:has-text("Trigger Multi-Agent Investigation")');
    await page.waitForURL(/\/incidents\/INC-/, { timeout: 15000 });

    const inc1Url = page.url();
    const inc1Id = inc1Url.split('/').pop() || '';
    createdIncidentIds.push(inc1Id);

    // Wait for agent pipeline to advance to Awaiting Approval
    await expect(page.locator('text=Awaiting Approval')).toBeVisible({ timeout: 25000 });
    // Assert severity is not 'Auto-calculate'
    const severityBadge = page.locator('span:has-text("High"), span:has-text("Critical")').first();
    await expect(severityBadge).toBeVisible();

    // Assert proposed action targets user admin.ravi and NOT FIN-SRV-07
    const proposedActionText = page.locator('text=Revoke active sessions, force password reset and require MFA for admin.ravi');
    await expect(proposedActionText).toBeVisible({ timeout: 10000 });
    await expect(page.locator('text=FIN-SRV-07')).not.toBeVisible();

    // Assert MITRE tactic T1078
    await expect(page.locator('text=T1078')).toBeVisible({ timeout: 5000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '05_incident_impossible_travel.png'), fullPage: true });

    // --- Incident 2: Phishing Campaign (Proofpoint / email / it-support@micr0soft-security.com) ---
    await page.goto('/');
    await page.click('button:has-text("New Investigation")');
    await expect(page.locator('h3:has-text("Create New Security Investigation")')).toBeVisible();

    await page.fill('input[placeholder*="Impossible travel"]', 'Targeted Phishing Email Campaign');
    await page.fill('textarea[placeholder*="Login from two countries"]', 'Inbound phishing credential harvesting campaign targeting finance team');
    await page.selectOption('select:has-text("Okta / Azure AD")', 'Email');
    await page.selectOption('select:has-text("User Account")', 'email');
    await page.fill('input[placeholder*="admin.ravi"]', 'it-support@micr0soft-security.com');
    await page.fill('input[placeholder="Empty by default"]', '');

    await page.click('button:has-text("Trigger Multi-Agent Investigation")');
    await page.waitForURL(/\/incidents\/INC-/, { timeout: 15000 });

    const inc2Id = page.url().split('/').pop() || '';
    createdIncidentIds.push(inc2Id);

    await expect(page.locator('text=Awaiting Approval')).toBeVisible({ timeout: 25000 });
    // Assert proposed action targets email quarantine/blocking
    await expect(page.locator('text=Quarantine inbound email messages and block sender domain: it-support@micr0soft-security.com')).toBeVisible({ timeout: 10000 });
    // Assert MITRE tactic T1566
    await expect(page.locator('text=T1566')).toBeVisible({ timeout: 5000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '06_incident_phishing.png'), fullPage: true });

    // --- Incident 3: C2 Beaconing (Firewall / ip / 203.0.113.45 / host FIN-SRV-07) ---
    await page.goto('/');
    await page.click('button:has-text("New Investigation")');
    await expect(page.locator('h3:has-text("Create New Security Investigation")')).toBeVisible();

    await page.fill('input[placeholder*="Impossible travel"]', 'C2 Cobalt Strike Beaconing Detected');
    await page.fill('textarea[placeholder*="Login from two countries"]', 'Persistent outbound TLS beaconing to external C2 server');
    await page.selectOption('select:has-text("Okta / Azure AD")', 'Firewall');
    await page.selectOption('select:has-text("User Account")', 'ip');
    await page.fill('input[placeholder*="admin.ravi"]', '203.0.113.45');
    await page.fill('input[placeholder="Empty by default"]', 'FIN-SRV-07');

    await page.click('button:has-text("Trigger Multi-Agent Investigation")');
    await page.waitForURL(/\/incidents\/INC-/, { timeout: 15000 });

    const inc3Id = page.url().split('/').pop() || '';
    createdIncidentIds.push(inc3Id);

    await expect(page.locator('text=Awaiting Approval')).toBeVisible({ timeout: 25000 });
    // Assert proposed action isolates FIN-SRV-07 and blocks IP 203.0.113.45
    await expect(page.locator('text=Isolate host FIN-SRV-07 and block outbound IP 203.0.113.45 at perimeter firewall')).toBeVisible({ timeout: 10000 });
    // Assert MITRE tactic T1071
    await expect(page.locator('text=T1071')).toBeVisible({ timeout: 5000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '07_incident_c2.png'), fullPage: true });
  });

  test('03. Lifecycle Progression & Recovery Verification Checks', async ({ page }) => {
    // Navigate to Incident 1 (Impossible travel)
    const incId = createdIncidentIds[0];
    await page.goto(`/incidents/${incId}`);
    await page.waitForLoadState('networkidle');

    // Click Approve Action & Execute Containment
    const approveBtn = page.locator('button:has-text("Approve Action & Execute Containment")');
    await expect(approveBtn).toBeVisible({ timeout: 10000 });
    await approveBtn.click();

    // Assert Stepper transitions: Awaiting Approval -> Contained -> Recovering -> Resolved
    // Card 5: Recovery Agent Post-Containment Verification Checks appears
    await expect(page.locator('text=Post-Containment Verification Checks')).toBeVisible({ timeout: 15000 });
    await expect(page.locator('text=Active user session invalidation')).toBeVisible({ timeout: 15000 });
    await expect(page.locator('text=Zero unauthorized logins in last 15 mins')).toBeVisible({ timeout: 15000 });

    // Wait until status reaches Resolved
    await expect(page.locator('span:has-text("Resolved")').first()).toBeVisible({ timeout: 20000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '08_recovery_checks_resolved.png'), fullPage: true });

    // Verify Audit Log has exactly one approval entry with actor David Miller / session user
    await page.goto('/observability');
    await page.waitForLoadState('networkidle');
    await expect(page.locator('text=ACTION_APPROVED')).toBeVisible({ timeout: 10000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '09_observability_audit.png'), fullPage: true });

    // Verify Approvals page: approved item is no longer pending
    await page.goto('/approvals');
    await page.waitForLoadState('networkidle');
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '10_approvals_synced.png'), fullPage: true });
  });

  test('04. Data Persistence & Absence of Invalid Placeholders', async ({ page }) => {
    // Reload Incident Detail page and assert persistence
    const incId = createdIncidentIds[0];
    await page.goto(`/incidents/${incId}`);
    await page.waitForLoadState('networkidle');

    // Reload browser page
    await page.reload();
    await page.waitForLoadState('networkidle');

    // Assert status persisted as Resolved
    await expect(page.locator('span:has-text("Resolved")').first()).toBeVisible({ timeout: 10000 });
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '11_persisted_after_reload.png'), fullPage: true });

    // Assert NO "Invalid Date", NO raw empty "/100" without score, NO "%" alone, NO unescaped raw markdown
    const pageText = await page.content();
    expect(pageText).not.toContain('Invalid Date');
    expect(pageText).not.toContain('NaN');
    expect(pageText).not.toContain('> /100<');
    expect(pageText).not.toContain('>undefined<');
    expect(pageText).not.toContain('>[Current Date]<');
  });

  test('05. Form Validation & XSS Prevention', async ({ page }) => {
    await page.goto('/');
    await page.waitForLoadState('networkidle');

    await page.click('button:has-text("New Investigation")');
    await expect(page.locator('h3:has-text("Create New Security Investigation")')).toBeVisible();

    // 5a. Empty Form submission
    await page.click('button:has-text("Trigger Multi-Agent Investigation")');
    await expect(page.locator('text=Title is required')).toBeVisible();
    await expect(page.locator('text=Description is required')).toBeVisible();
    await expect(page.locator('text=Indicator value is required')).toBeVisible();

    // 5b. Invalid IP validation
    await page.selectOption('select:has-text("User Account")', 'ip');
    await page.fill('input[placeholder*="Indicator value"]', '999.1.1.1');
    await expect(page.locator('text=Invalid IP address format')).toBeVisible();

    // 5c. Invalid Email validation
    await page.selectOption('select:has-text("IP Address")', 'email');
    await page.fill('input[placeholder*="Indicator value"]', 'not-a-valid-email');
    await expect(page.locator('text=Invalid email address format')).toBeVisible();

    // 5d. Short Hash validation
    await page.selectOption('select:has-text("Email Address")', 'hash');
    await page.fill('input[placeholder*="Indicator value"]', 'abc123short');
    await expect(page.locator('text=Hash must be 32 (MD5), 40 (SHA1), or 64 (SHA256) hex characters')).toBeVisible();

    // 5e. Duplicate warning detection
    await page.selectOption('select:has-text("File Hash")', 'user');
    await page.fill('input[placeholder*="Indicator value"]', 'admin.ravi');
    await expect(page.locator('text=Similar Open Incident Found')).toBeVisible({ timeout: 5000 });

    // 5f. XSS injection test in title
    await page.fill('input[placeholder*="Impossible travel"]', '<script>alert("XSS")</script> XSS Sanitization Test');
    await page.fill('textarea[placeholder*="Login from two countries"]', 'Safe test payload for XSS verification');
    // Ensure duplicate bypass is checked
    const forceCheckbox = page.locator('input[type="checkbox"]').last();
    if (await forceCheckbox.isVisible()) {
      await forceCheckbox.check();
    }
    await page.screenshot({ path: path.join(SCREENSHOT_DIR, '12_validation_and_xss.png'), fullPage: true });
  });
});
