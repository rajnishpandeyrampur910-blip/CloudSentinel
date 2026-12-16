const money = value => new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' }).format(Number(value || 0));
let report = null;
let toastTimer;

async function loadBundledReport() {
  try {
    const response = await fetch('./sample_report.json');
    if (!response.ok) throw new Error('sample unavailable');
    return await response.json();
  } catch (_) {
    return demoReport;
  }
}

const demoReport = {
  schema_version: '2.0', scanned_at: 'Built-in interactive demo', account_id: '123456789012', region: 'multi-region',
  regions: ['us-east-1','ap-south-1','eu-west-1'], cloud_health_score: 58, estimated_monthly_savings: 82.01,
  forecast_30_day_spend: 224.15,
  tag_hygiene: { untagged_spend_percent: 38.4, resources_missing_tags: 4, resources_assessed: 12 },
  breakdown: { cost: { score: 76, findings: 3, estimated_monthly_savings: 82.01 }, security: { score: 40, findings: 3, estimated_monthly_savings: 0 }, governance: { findings: 4 } },
  findings: [
    { id:'s3_public_acl:us-east-1:demo-public',category:'security',severity:'HIGH',region:'us-east-1',resource:'demo-public',title:'S3 bucket has public ACL access',evidence:'Bucket ACL grants access to AllUsers.',remediation:'Remove public grants and enable all S3 Block Public Access settings.',cis_controls:['CIS AWS Foundations Benchmark v3.0.0 2.1.4'],cli_commands:['aws s3api put-public-access-block --bucket demo-public --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true'],terraform_patch:'resource "aws_s3_bucket_public_access_block" "cloudsentinel" {\n  bucket = "demo-public"\n  block_public_acls = true\n  ignore_public_acls = true\n  block_public_policy = true\n  restrict_public_buckets = true\n}',estimated_monthly_savings:0 },
    { id:'underutilized_ec2:eu-west-1:i-demo',category:'cost',severity:'MEDIUM',region:'eu-west-1',resource:'i-demo',title:'EC2 instance is underutilized',evidence:'14-day average CPU was 4.2% for t3.large; suggested next size is t3.medium.',remediation:'Validate memory and latency before downsizing.',cis_controls:[],cli_commands:['aws ec2 stop-instances --instance-ids i-demo --region eu-west-1','aws ec2 modify-instance-attribute --instance-id i-demo --instance-type Value=t3.medium --region eu-west-1','aws ec2 start-instances --instance-ids i-demo --region eu-west-1'],terraform_patch:'resource "aws_instance" "rightsize" {\n  instance_type = "t3.medium"\n}',estimated_monthly_savings:33.41 },
    { id:'idle_nat_gateway:ap-south-1:nat-demo',category:'cost',severity:'MEDIUM',region:'ap-south-1',resource:'nat-demo',title:'NAT Gateway has negligible 14-day outbound traffic',evidence:'Mean hourly egress is below 1 MB/hour.',remediation:'Check private routes before removing the idle gateway.',cis_controls:[],cli_commands:['aws ec2 delete-nat-gateway --nat-gateway-id nat-demo --region ap-south-1'],terraform_patch:'# Remove the NAT Gateway and its unused routes after dependency review.',estimated_monthly_savings:32.4 },
    { id:'targetless_alb:us-east-1:alb-demo',category:'cost',severity:'LOW',region:'us-east-1',resource:'alb-demo',title:'Application Load Balancer has no target groups',evidence:'No target groups are associated with this ALB.',remediation:'Attach the intended target group or remove the unused load balancer.',cis_controls:[],cli_commands:['aws elbv2 delete-load-balancer --load-balancer-arn alb-demo --region us-east-1'],terraform_patch:'resource "aws_lb_target_group_attachment" "target" {\n  target_group_arn = "<TARGET_GROUP_ARN>"\n  target_id = "<TARGET_ID>"\n  port = 80\n}',estimated_monthly_savings:16.2 },
    { id:'iam_stale_access_key:global:AKIA-DEMO',category:'security',severity:'HIGH',region:'global',resource:'AKIA-DEMO',title:'Active IAM access key is older than 90 days',evidence:'The active key is 130 days old.',remediation:'Rotate with a new key, validate consumers, then deactivate the old key.',cis_controls:['CIS AWS Foundations Benchmark v3.0.0 1.14'],cli_commands:['aws iam update-access-key --user-name demo-app --access-key-id AKIA-DEMO --status Inactive'],terraform_patch:'resource "aws_iam_access_key" "rotated" {\n  user = "demo-app"\n  status = "Inactive"\n}',estimated_monthly_savings:0 },
    { id:'unencrypted_rds:eu-west-1:db-demo',category:'security',severity:'HIGH',region:'eu-west-1',resource:'db-demo',title:'RDS DB storage is not encrypted at rest',evidence:'StorageEncrypted=false.',remediation:'Restore an encrypted snapshot into a replacement DB and cut over.',cis_controls:['CIS AWS Foundations Benchmark v3.0.0 2.3.1'],cli_commands:['aws rds create-db-snapshot --db-instance-identifier db-demo --db-snapshot-identifier db-demo-copy'],terraform_patch:'resource "aws_db_instance" "encrypted" {\n  storage_encrypted = true\n}',estimated_monthly_savings:0 }
  ], warnings: []
};

function renderFinding(item) {
  const severity = String(item.severity || 'LOW').toUpperCase();
  const commands = Array.isArray(item.cli_commands) ? item.cli_commands : (item.cli_command ? [item.cli_command] : []);
  const el = document.createElement('article');
  el.className = 'finding-card';
  const controls = Array.isArray(item.cis_controls) && item.cis_controls.length ? item.cis_controls : ['CloudSentinel custom check'];
  el.innerHTML = `<div class="finding-main"><div class="finding-tags"><span class="severity-tag ${severity.toLowerCase()}">${severity}</span><span class="category-tag">${escapeHtml(item.category || 'security')}</span><span class="region-tag">${escapeHtml(item.region || 'global')}</span></div><h3>${escapeHtml(item.title || item.check || 'Finding')}</h3><p class="resource-line">${escapeHtml(item.resource || '')}</p><p class="finding-evidence">${escapeHtml(item.evidence || '')}</p><div class="cis-controls"><span>CIS CONTROL</span>${controls.map(control => `<b>${escapeHtml(control)}</b>`).join('')}</div><div class="fix-block"><strong>Recommended fix</strong><p>${escapeHtml(item.remediation || 'Review this resource and apply the recommended control.')}</p></div>${Number(item.estimated_monthly_savings || 0) ? `<div class="saving-line">Potential savings <strong>${money(item.estimated_monthly_savings)}/mo</strong></div>` : ''}</div><div class="command-panel"><div class="code-toggle"><button type="button" class="code-mode active" data-mode="cli">AWS CLI</button><button type="button" class="code-mode" data-mode="terraform">Terraform</button></div><div class="code-content"></div></div>`;
  const content = el.querySelector('.code-content');
  const renderCode = mode => {
    el.querySelectorAll('.code-mode').forEach(button => button.classList.toggle('active', button.dataset.mode === mode));
    if (mode === 'terraform') {
      const patch = item.terraform_patch || '# No Terraform patch was included in this report.';
      content.innerHTML = `<div class="command-heading"><span>TERRAFORM PATCH</span><button type="button" class="copy-button">Copy</button></div><pre><code>${escapeHtml(patch)}</code></pre>`;
      content.querySelector('.copy-button').addEventListener('click', event => copyCommand(patch, event.currentTarget));
    } else {
      const supportingFiles = Array.isArray(item.supporting_files) ? item.supporting_files : [];
      content.innerHTML = `<div class="command-heading"><span>CLI REMEDIATION</span><span class="safe-label">Review before running</span></div>${commands.map((command, i) => `<div class="command-row"><code>${escapeHtml(command)}</code><button class="copy-button" type="button" aria-label="Copy command ${i + 1}">Copy</button></div>`).join('') || '<p class="no-command">See remediation steps above.</p>'}${supportingFiles.map((file, i) => `<div class="support-file"><button class="copy-button support-download" data-index="${i}" type="button">Download ${escapeHtml(file.filename)}</button><pre><code>${escapeHtml(file.content)}</code></pre></div>`).join('')}`;
      content.querySelectorAll('.command-row .copy-button').forEach((button, i) => button.addEventListener('click', () => copyCommand(commands[i], button)));
      content.querySelectorAll('.support-download').forEach(button => button.addEventListener('click', () => {
        const file = supportingFiles[Number(button.dataset.index)];
        const url = URL.createObjectURL(new Blob([file.content], { type: 'application/json' }));
        const anchor = document.createElement('a'); anchor.href = url; anchor.download = file.filename; anchor.click(); URL.revokeObjectURL(url);
      }));
    }
  };
  el.querySelectorAll('.code-mode').forEach(button => button.addEventListener('click', () => renderCode(button.dataset.mode)));
  renderCode('cli');
  return el;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
}

function setMeter(id, score) {
  const node = document.getElementById(id);
  node.style.width = `${Math.max(0, Math.min(100, Number(score || 0)))}%`;
}

function render() {
  const breakdown = report.breakdown || {};
  const cost = breakdown.cost || {};
  const security = breakdown.security || {};
  const findings = Array.isArray(report.findings) ? report.findings : [];
  const high = findings.filter(f => f.severity === 'HIGH').length;
  const medium = findings.filter(f => f.severity === 'MEDIUM').length;
  const low = findings.filter(f => f.severity === 'LOW').length;
  document.getElementById('account-region').textContent = `${report.account_id || 'AWS account'} · ${report.region || 'region unavailable'}`;
  document.getElementById('scan-date').textContent = `Scanned ${report.scanned_at || 'date unavailable'}`;
  const hygiene = report.tag_hygiene || {};
  document.getElementById('untagged-spend').textContent = `${Number(hygiene.untagged_spend_percent || 0).toFixed(1)}%`;
  document.getElementById('forecast-spend').textContent = money(report.forecast_30_day_spend || 0);
  document.getElementById('tag-resources').textContent = `${hygiene.resources_missing_tags || 0} / ${hygiene.resources_assessed || 0}`;
  document.getElementById('health-score').textContent = Number(report.cloud_health_score ?? 100);
  setMeter('score-meter', report.cloud_health_score ?? 100);
  document.getElementById('score-caption').textContent = Number(report.cloud_health_score ?? 100) >= 80 ? 'Healthy posture across scanned checks' : 'Review findings to improve your score';
  document.getElementById('savings-total').textContent = money(report.estimated_monthly_savings);
  document.getElementById('finding-total').textContent = findings.length;
  document.getElementById('nav-count').textContent = findings.length;
  document.getElementById('findings-heading-count').textContent = findings.length;
  document.getElementById('high-count').textContent = `${high} high`;
  document.getElementById('medium-count').textContent = `${medium} medium`;
  document.getElementById('low-count').textContent = `${low} low`;
  document.getElementById('cost-score').textContent = `${cost.score ?? 100}`;
  document.getElementById('security-score').textContent = `${security.score ?? 100}`;
  document.getElementById('cost-findings').textContent = `${cost.findings ?? findings.filter(f => f.category === 'cost').length} cost findings`;
  document.getElementById('security-findings').textContent = `${security.findings ?? findings.filter(f => f.category === 'security').length} security findings`;
  document.getElementById('cost-savings').textContent = `${money(cost.estimated_monthly_savings ?? 0)}/mo`;
  setMeter('cost-meter', cost.score ?? 100);
  setMeter('security-meter', security.score ?? 100);
  renderSimulator(findings, cost, security);
  document.getElementById('severity-filter').dispatchEvent(new Event('change'));
}

function renderSimulator(findings, cost, security) {
  const items = findings.filter(f => f.category === 'cost' && Number(f.estimated_monthly_savings || 0) > 0);
  const host = document.getElementById('simulator-items');
  host.replaceChildren();
  if (!items.length) {
    host.innerHTML = '<p class="no-command">No priced cost findings are available to model.</p>';
  } else {
    items.forEach((item, index) => {
      const label = document.createElement('label');
      label.className = 'simulator-item';
      label.innerHTML = `<input type="checkbox" checked data-index="${index}"><span><b>${escapeHtml(item.title || item.check)}</b><small>${escapeHtml(item.resource || '')} · ${escapeHtml(item.region || '')}</small></span><strong>${money(item.estimated_monthly_savings)}/mo</strong>`;
      host.append(label);
    });
  }
  const scoreCost = Number(cost.score ?? 100);
  const scoreSecurity = Number(security.score ?? 100);
  const penalty = { HIGH: 20, MEDIUM: 10, LOW: 4 };
  const refresh = () => {
    const selectedIndexes = new Set([...host.querySelectorAll('input:checked')].map(input => Number(input.dataset.index)));
    const selected = items.filter((_, index) => selectedIndexes.has(index));
    const projectedSavings = selected.reduce((sum, item) => sum + Number(item.estimated_monthly_savings || 0), 0);
    const restored = selected.reduce((sum, item) => sum + Number(penalty[item.severity] || 0), 0);
    const projectedCostScore = Math.min(100, scoreCost + restored);
    const projectedScore = Math.round((projectedCostScore + scoreSecurity) / 2);
    document.getElementById('projected-monthly').textContent = money(projectedSavings);
    document.getElementById('projected-annual').textContent = money(projectedSavings * 12);
    document.getElementById('projected-score').textContent = projectedScore;
  };
  host.querySelectorAll('input').forEach(input => input.addEventListener('change', refresh));
  refresh();
}

function filterFindings() {
  const selected = document.getElementById('severity-filter').value;
  const list = document.getElementById('findings-list');
  list.replaceChildren();
  const matching = (report?.findings || []).filter(f => selected === 'ALL' || f.severity === selected);
  matching.forEach(f => list.append(renderFinding(f)));
  document.getElementById('empty-state').hidden = matching.length > 0;
}

async function copyCommand(command, button) {
  try {
    await navigator.clipboard.writeText(command);
    button.textContent = 'Copied';
    showToast('Command copied to clipboard');
    setTimeout(() => { button.textContent = 'Copy'; }, 1400);
  } catch (_) { showToast('Clipboard access is unavailable in this browser'); }
}

function showToast(message) {
  const toast = document.getElementById('toast');
  toast.textContent = message;
  toast.classList.add('visible');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('visible'), 2200);
}

document.getElementById('severity-filter').addEventListener('change', filterFindings);
document.getElementById('report-upload').addEventListener('change', async event => {
  const file = event.target.files?.[0];
  if (!file) return;
  try {
    const parsed = JSON.parse(await file.text());
    if (!parsed || !Array.isArray(parsed.findings) || typeof parsed.cloud_health_score !== 'number') throw new Error('missing required fields');
    report = parsed;
    render();
    showToast(`Loaded ${file.name}`);
  } catch (error) { showToast(`Could not load report: ${error.message}`); }
  event.target.value = '';
});

document.getElementById('csv-export').addEventListener('click', () => {
  const columns = ['id','severity','category','region','resource','title','estimated_monthly_savings','cis_controls','cli_commands','terraform_patch'];
  const quote = value => `"${String(value ?? '').replaceAll('"', '""')}"`;
  const rows = [columns.map(quote).join(',')];
  (report?.findings || []).forEach(item => rows.push(columns.map(key => quote(Array.isArray(item[key]) ? item[key].join(' | ') : item[key])).join(',')));
  const url = URL.createObjectURL(new Blob([rows.join('\r\n')], { type: 'text/csv;charset=utf-8' }));
  const anchor = document.createElement('a'); anchor.href = url; anchor.download = 'cloudsentinel_findings.csv'; anchor.click(); URL.revokeObjectURL(url);
});
document.getElementById('print-report').addEventListener('click', () => window.print());

loadBundledReport().then(data => { report = data; render(); });
