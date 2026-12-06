import app from 'flarum/forum/app';
import Page from 'flarum/common/components/Page';
import Button from 'flarum/common/components/Button';
import LoadingIndicator from 'flarum/common/components/LoadingIndicator';
import LogInModal from 'flarum/forum/components/LogInModal';

const STAT_LABELS = { malicious: '恶意', suspicious: '可疑', undetected: '未检出', harmless: '无害', unsupported: '不支持', timeout: '超时', failure: '失败' };
const LEVELS = { unknown: '未知', low: '低风险', suspicious: '可疑', high: '高风险', critical: '严重风险' };
const STATUSES = { pending: '检测中', done: '已完成', partial: '部分完成', failed: '失败' };
const date = (value) => value ? new Date(typeof value === 'number' ? value * 1000 : value).toLocaleString() : '—';
const size = (value) => value != null && Number.isFinite(Number(value)) ? `${(Number(value) / 1048576).toFixed(2)} MB` : '—';
const message = (error) => error?.response?.errors?.[0]?.detail || error?.response?.error || error?.message || '请求失败，请稍后重试。';

export default class ScanPage extends Page {
  oninit(vnode) {
    super.oninit(vnode);
    this.config = null;
    this.configLoading = true;
    this.configError = '';
    this.error = '';
    this.historyError = '';
    this.detailError = '';
    this.publicRecords = [];
    this.publicPage = 1;
    this.publicHasMore = false;
    this.publicLoading = false;
    this.publicError = '';
    this.publicVersion = 0;
    this.configVersion = 0;
    this.records = [];
    this.page = 1;
    this.hasMore = false;
    this.all = false;
    this.historyLoading = false;
    this.historyVersion = 0;
    this.selectionVersion = 0;
    this.selected = null;
    this.selectedPublic = false;
    this.detailLoading = false;
    this.refreshing = false;
    this.submitting = false;
    this.method = 'file';
    this.sha256 = '';
    this.file = null;
    this.consent = false;
    this.removed = false;
    this.timer = null;
    app.setTitle('病毒检测');
    this.loggedIn = !!app.session.user;
    this.loadPublicHistory(1);
    if (this.loggedIn) {
      this.loadConfig();
      this.loadHistory(1);
    } else this.configLoading = false;
  }

  onbeforeupdate(vnode) {
    const loggedIn = !!app.session.user;
    if (loggedIn !== this.loggedIn) {
      this.loggedIn = loggedIn;
      // Authentication changes must never reinterpret a public selection as private.
      if (!this.selectedPublic) this.closeRecord();
      this.records = [];
      this.all = false;
      if (loggedIn) { this.loadConfig(); this.loadHistory(1); }
      else { this.historyVersion++; this.configVersion++; this.historyLoading = false; this.configLoading = false; this.configError = ''; this.config = null; }
    }
    return super.onbeforeupdate(vnode);
  }

  onremove(vnode) {
    this.removed = true;
    this.publicVersion++;
    this.historyVersion++;
    this.selectionVersion++;
    clearTimeout(this.timer);
    super.onremove(vnode);
  }

  api(path, options = {}) {
    return app.request({ url: app.forum.attribute('apiUrl') + path, ...options });
  }

  async loadConfig() {
    const version = ++this.configVersion;
    this.configLoading = true;
    this.configError = '';
    try {
      const config = await this.api('/lcs-scans/config');
      if (!this.removed && version === this.configVersion) this.config = config;
    } catch (error) {
      if (!this.removed && version === this.configVersion) this.configError = message(error);
    } finally {
      if (!this.removed && version === this.configVersion) { this.configLoading = false; m.redraw(); }
    }
  }

  async loadPublicHistory(page) {
    const version = ++this.publicVersion;
    this.publicLoading = true;
    this.publicError = '';
    try {
      const result = await this.api(`/lcs-public-scans?page=${page}`);
      if (this.removed || version !== this.publicVersion) return;
      this.publicRecords = result.records || [];
      this.publicPage = page;
      this.publicHasMore = !!result.has_more;
    } catch (error) {
      if (!this.removed && version === this.publicVersion) this.publicError = message(error);
    } finally {
      if (!this.removed && version === this.publicVersion) { this.publicLoading = false; m.redraw(); }
    }
  }

  async loadHistory(page) {
    const version = ++this.historyVersion;
    this.historyLoading = true;
    this.historyError = '';
    try {
      const result = await this.api(`/lcs-scans?page=${page}${this.all ? '&all=1' : ''}`);
      if (this.removed || version !== this.historyVersion) return;
      this.records = result.records || [];
      this.page = page;
      this.hasMore = !!result.has_more;
    } catch (error) {
      if (!this.removed && version === this.historyVersion) this.historyError = message(error);
    } finally {
      if (!this.removed && version === this.historyVersion) { this.historyLoading = false; m.redraw(); }
    }
  }

  schedulePoll() {
    clearTimeout(this.timer);
    if (this.removed || this.selectedPublic || this.selected?.status !== 'pending') return;
    const id = this.selected.id;
    const version = this.selectionVersion;
    this.timer = setTimeout(() => {
      if (this.removed || version !== this.selectionVersion || this.selected?.id !== id) return;
      // Refresh one selected pending record only. Never poll the history list.
      this.refresh(true);
    }, 20000);
  }

  acceptRecord(record) {
    this.selected = record;
    if (this.selectedPublic) this.publicRecords = this.publicRecords.map((old) => old.id === record.id ? record : old);
    else this.records = this.records.map((old) => old.id === record.id ? record : old);
    this.schedulePoll();
  }

  async select(record, isPublic = false) {
    clearTimeout(this.timer);
    const version = ++this.selectionVersion;
    this.selectedPublic = isPublic;
    this.selected = record;
    this.refreshing = false;
    this.detailLoading = true;
    this.detailError = '';
    try {
      const result = await this.api(`/${isPublic ? 'lcs-public-scans' : 'lcs-scans'}/${encodeURIComponent(record.id)}`);
      if (!this.removed && version === this.selectionVersion) this.acceptRecord(result.record);
    } catch (error) {
      if (!this.removed && version === this.selectionVersion) this.detailError = message(error);
    } finally {
      if (!this.removed && version === this.selectionVersion) {
        this.detailLoading = false;
        this.schedulePoll();
        m.redraw();
      }
    }
  }

  closeRecord() {
    clearTimeout(this.timer);
    this.selectionVersion++;
    this.selected = null;
    this.selectedPublic = false;
    this.detailLoading = false;
    this.refreshing = false;
    this.detailError = '';
  }

  async refresh(automatic = false) {
    if (this.selectedPublic || !app.session.user || !this.selected || this.refreshing || this.detailLoading) return;
    clearTimeout(this.timer);
    const id = this.selected.id;
    const version = this.selectionVersion;
    this.refreshing = true;
    this.detailError = '';
    try {
      const result = await this.api(`/lcs-scans/${encodeURIComponent(id)}/refresh`, { method: 'POST', body: {} });
      if (!this.removed && version === this.selectionVersion) this.acceptRecord(result.record);
    } catch (error) {
      if (!this.removed && version === this.selectionVersion) this.detailError = message(error);
    } finally {
      if (!this.removed && version === this.selectionVersion) {
        this.refreshing = false;
        // Failed automatic requests pause polling, avoiding endless quota/error loops.
        if (!this.detailError || !automatic) this.schedulePoll();
        m.redraw();
      }
    }
  }

  async submit(event) {
    event.preventDefault();
    if (this.submitting || !app.session.user || !this.config) return;
    this.error = '';
    if (!this.consent) { this.error = '请先阅读并同意第三方检测与数据保留说明。'; return; }
    let options;
    if (this.method === 'file') {
      if (!this.file) { this.error = '请选择需要检测的文件。'; return; }
      if (this.file.size > Number(this.config.max_mb) * 1048576) { this.error = `文件超过 ${this.config.max_mb} MB 限制。`; return; }
      const body = new FormData();
      body.append('file', this.file);
      body.append('consent', '1');
      body.append('public_consent', '1');
      options = { body, serialize: (data) => data, headers: { 'Content-Type': undefined } };
    } else {
      const sha256 = this.sha256.trim().toLowerCase();
      if (!/^[a-f0-9]{64}$/.test(sha256)) { this.error = '请输入 64 位十六进制 SHA-256。'; return; }
      options = { body: { sha256, consent: true, public_consent: true } };
    }
    this.submitting = true;
    try {
      const result = await this.api('/lcs-scans', { method: 'POST', ...options });
      if (this.removed) return;
      this.closeRecord();
      this.acceptRecord(result.record);
      this.file = null;
      this.sha256 = '';
      this.consent = false;
      if (this.fileInput) this.fileInput.value = '';
      this.loadHistory(1);
    } catch (error) {
      if (!this.removed) this.error = message(error);
    } finally {
      if (!this.removed) { this.submitting = false; m.redraw(); }
    }
  }

  view() {
    return <div className="LcsVirusPage">
      <header className="Hero"><div className="container"><h1><i className="fas fa-shield-alt" aria-hidden="true" /> 病毒检测</h1><p>多引擎威胁分析 · 文件与 SHA-256 查询</p></div></header>
      <div className="container LcsVirus-layout">
        <section className="LcsVirus-card LcsVirus-public">
          <h2>最近公开报告</h2>
          <p className="helpText">无需登录即可查看。仅公开明确同意公开的新提交且已完成或部分完成的报告，保留 15 天；历史私有记录不会自动公开。文件名由提交者提供，未经核实；本站不提供文件下载。</p>
          {this.publicError && <p className="LcsVirus-error" role="alert">{this.publicError} <Button className="Button" onclick={() => this.loadPublicHistory(this.publicPage)}>重试</Button></p>}
          {this.publicLoading ? <LoadingIndicator /> : this.publicRecords.length ? <div className="LcsVirus-tableWrap"><table className="LcsVirus-table"><thead><tr><th>提交的文件名（未经核实） / SHA-256</th><th>风险 / 威胁摘要</th><th>时间</th><th>操作</th></tr></thead><tbody>{this.publicRecords.map((record) => <tr key={record.id}><td className="LcsVirus-break"><strong>{record.file_name || '哈希查询'}</strong><div className="LcsVirus-mono">{record.sha256 || '—'}</div></td><td className="LcsVirus-break"><strong>{LEVELS[record.assessment?.level] || LEVELS.unknown}{record.assessment?.score != null ? ` · ${record.assessment.score}/100` : ''}</strong><p>{record.assessment?.explanation || '暂无威胁摘要'}</p><span className="LcsVirus-meta">{STATUSES[record.status] || record.status}</span></td><td>{date(record.created_at)}</td><td><Button className="Button Button--link" onclick={() => this.select(record, true)}>查看报告</Button></td></tr>)}</tbody></table></div> : <p className="LcsVirus-empty">暂无公开报告。</p>}
          <nav className="LcsVirus-pagination" aria-label="公开报告分页"><Button className="Button" disabled={this.publicLoading || this.publicPage <= 1} onclick={() => this.loadPublicHistory(this.publicPage - 1)}>上一页</Button><span>第 {this.publicPage} 页</span><Button className="Button" disabled={this.publicLoading || !this.publicHasMore} onclick={() => this.loadPublicHistory(this.publicPage + 1)}>下一页</Button></nav>
        </section>
        {this.selected && this.report()}
        <section className="LcsVirus-card">
          <h2>提交检测</h2>
          <p className="helpText">检测结果仅供参考。未检出不代表安全，请勿上传密码、个人隐私或其他敏感文件。</p>
          {this.configLoading ? <LoadingIndicator /> : this.configError ? <div role="alert" className="LcsVirus-error">{this.configError} <Button className="Button" onclick={() => this.loadConfig()}>重试</Button></div> : this.config && <p className="LcsVirus-meta">文件上限 {this.config.max_mb} MB · 模式 {this.config.mode === 'both' ? '双服务商' : '随机服务商'} · 服务 {this.config.providers?.join(' / ') || '暂无'} · 记录保留 {this.config.retention_days ?? 15} 天</p>}
          {!app.session.user ? <div className="LcsVirus-empty"><p>请登录后上传文件、查询哈希并查看个人记录。</p><Button className="Button Button--primary" onclick={() => app.modal.show(LogInModal)}>登录</Button></div> : <form onsubmit={(event) => this.submit(event)}>
            <fieldset disabled={this.submitting || !this.config || this.configLoading}>
              <div className="LcsVirus-tabs" role="group" aria-label="检测方式">
                <Button className={'Button ' + (this.method === 'file' ? 'Button--primary' : '')} onclick={() => { this.method = 'file'; }}>上传文件</Button>
                <Button className={'Button ' + (this.method === 'hash' ? 'Button--primary' : '')} onclick={() => { this.method = 'hash'; }}>SHA-256 查询</Button>
              </div>
              {this.method === 'file' ? <div className="Form-group LcsVirus-dropzone" ondragover={(event) => { event.preventDefault(); }} ondrop={(event) => { event.preventDefault(); if (!this.submitting && this.config && event.dataTransfer.files.length) { this.file = event.dataTransfer.files[0]; if (this.fileInput) this.fileInput.value = ''; } }}><label for="lcs-file">选择文件（也可拖放至此）</label><input id="lcs-file" type="file" className="FormControl" oncreate={(vnode) => { this.fileInput = vnode.dom; }} onchange={(event) => { this.file = event.target.files[0] || null; }} />{this.file && <p className="helpText">{this.file.name} · {size(this.file.size)}</p>}</div> : <div className="Form-group"><label for="lcs-sha">SHA-256</label><input id="lcs-sha" className="FormControl LcsVirus-mono" type="text" maxlength="64" spellcheck="false" autocomplete="off" value={this.sha256} oninput={(event) => { this.sha256 = event.target.value; }} placeholder="64 位十六进制文件哈希" /><p className="helpText">仅查询哈希，不上传原始文件；服务商可能没有对应报告。</p></div>}
              <label className="LcsVirus-consent"><input type="checkbox" checked={this.consent} onchange={(event) => { this.consent = event.target.checked; }} /><span><strong>我明确同意：提交的文件名、SHA-256 哈希及检测报告将在本站公开 15 天，访客无需登录即可查看；用户身份不公开，本站不提供文件下载。</strong> 我同意将文件或哈希发送至配置的第三方检测服务，文件可能被服务商留存或共享；我确认有权提交并公开此内容。已有私有记录不会因此公开。</span></label>
              {this.error && <p className="LcsVirus-error" role="alert">{this.error}</p>}
              <Button type="submit" className="Button Button--primary" loading={this.submitting} disabled={!this.consent}>提交检测</Button>
            </fieldset>
          </form>}
        </section>
        {app.session.user && <section className="LcsVirus-card">
          <div className="LcsVirus-heading"><h2>检测历史</h2>{app.session.user.isAdmin() && <label><input type="checkbox" checked={this.all} disabled={this.historyLoading} onchange={(event) => { this.all = event.target.checked; this.records = []; this.loadHistory(1); }} /> 查看所有用户</label>}</div>
          <p className="helpText">{this.all ? '管理员视图：所有用户的检测记录。' : '仅显示当前用户的检测记录。'}</p>
          {this.historyError && <p className="LcsVirus-error" role="alert">{this.historyError} <Button className="Button" onclick={() => this.loadHistory(this.page)}>重试</Button></p>}
          {this.historyLoading ? <LoadingIndicator /> : this.records.length ? <div className="LcsVirus-tableWrap"><table className="LcsVirus-table"><thead><tr><th>文件 / 哈希</th>{this.all && <th>用户</th>}<th>状态</th><th>创建时间</th><th>操作</th></tr></thead><tbody>{this.records.map((record) => <tr key={record.id}><td className="LcsVirus-break">{record.file_name || record.sha256 || record.id}</td>{this.all && <td>{record.username || record.user_id}</td>}<td>{STATUSES[record.status] || record.status}</td><td>{date(record.created_at)}</td><td><Button className="Button Button--link" onclick={() => this.select(record)}>查看报告</Button></td></tr>)}</tbody></table></div> : <p className="LcsVirus-empty">暂无检测记录。</p>}
          <nav className="LcsVirus-pagination" aria-label="检测历史分页"><Button className="Button" disabled={this.historyLoading || this.page <= 1} onclick={() => this.loadHistory(this.page - 1)}>上一页</Button><span>第 {this.page} 页</span><Button className="Button" disabled={this.historyLoading || !this.hasMore} onclick={() => this.loadHistory(this.page + 1)}>下一页</Button></nav>
        </section>}
      </div>
    </div>;
  }

  report() {
    const record = this.selected;
    const assessment = record.assessment || {};
    const level = Object.hasOwn(LEVELS, assessment.level) ? assessment.level : 'unknown';
    return <section className="LcsVirus-card" aria-live="polite">
      <div className="LcsVirus-heading"><h2>{this.selectedPublic ? '公开检测报告' : '检测报告'}</h2><Button className="Button Button--link" onclick={() => this.closeRecord()}>关闭报告</Button></div>
      {this.detailLoading ? <LoadingIndicator /> : <div>
        <div className={'LcsVirus-assessment LcsVirus-level--' + level}><div className="LcsVirus-score">{assessment.score == null ? '—' : assessment.score}<small>/ 100</small></div><div><strong>{LEVELS[level]}</strong><p>{assessment.explanation || '暂无评估说明。'}</p>{assessment.partial && <p>结果不完整：部分引擎未返回有效结果。</p>}<span className="helpText">风险分越高表示风险越高；这不是安全保证。</span></div></div>
        {this.selectedPublic && <p className="LcsVirus-publicNotice">文件名由提交者提供，未经核实，不代表文件真实内容或来源。此公开报告仅供查阅，不提供文件下载；用户身份不公开。</p>}
        <dl className="LcsVirus-facts"><dt>{this.selectedPublic ? '提交的文件名（未经核实）' : '文件名'}</dt><dd>{record.file_name || '哈希查询'}</dd><dt>SHA-256</dt><dd className="LcsVirus-mono">{record.sha256 || '—'}</dd><dt>文件大小 / MIME</dt><dd>{size(record.file_size)} / {record.mime || '—'}</dd><dt>状态</dt><dd>{STATUSES[record.status] || record.status}</dd>{!this.selectedPublic && [<dt>提交用户</dt>, <dd>{record.username || record.user_id || '—'}</dd>]}<dt>创建 / 到期</dt><dd>{date(record.created_at)} / {date(record.expires_at)}</dd></dl>
        {!this.selectedPublic && <div className="LcsVirus-actions"><Button className="Button" loading={this.refreshing} disabled={this.refreshing} onclick={() => this.refresh()}>刷新报告</Button>{record.status === 'pending' && <span className="helpText">仅当前检测中报告每 20 秒更新一次；关闭报告即停止。</span>}</div>}
        {this.detailError && <p className="LcsVirus-error" role="alert">{this.detailError}{this.selectedPublic ? '（可关闭后重新打开报告。）' : '（自动刷新已暂停，可手动重试。）'}</p>}
        {(record.reports || []).map((report, index) => <article className="LcsVirus-provider" key={`${report.provider}-${index}`}>
          <h3>{report.provider} <span className="LcsVirus-meta">{STATUSES[report.status] || report.status} · {date(report.scanned_at)}</span></h3>
          {!this.selectedPublic && report.error && <p className="LcsVirus-error">{String(report.error)}</p>}
          <div className="LcsVirus-stats">{Object.entries(STAT_LABELS).map(([key, label]) => <div key={key}><strong>{report.stats?.[key] ?? 0}</strong><span>{label}</span></div>)}</div>
          {Object.keys(report.metadata || {}).length > 0 && <details><summary>服务商元数据</summary><dl className="LcsVirus-facts">{Object.entries(report.metadata).map(([key, value]) => <div className="LcsVirus-factRow" key={key}><dt>{key}</dt><dd>{value == null ? '—' : String(value)}</dd></div>)}</dl></details>}
          <details open><summary>引擎检测明细（{report.details?.length || 0}）</summary>{report.details?.length ? <div className="LcsVirus-tableWrap"><table className="LcsVirus-table"><thead><tr><th>引擎</th><th>分类</th><th>威胁名称</th><th>版本</th><th>更新时间</th></tr></thead><tbody>{report.details.map((detail, i) => <tr key={i}><td>{detail.engine || '—'}</td><td>{STAT_LABELS[detail.category] || detail.category || '—'}</td><td>{detail.name || '—'}</td><td>{detail.version || '—'}</td><td>{detail.updated || '—'}</td></tr>)}</tbody></table></div> : <p className="helpText">暂无引擎明细。</p>}</details>
        </article>)}
        {!record.reports?.length && <p className="LcsVirus-empty">暂无服务商报告，检测中时请等待。</p>}
      </div>}
      {this.detailLoading && this.detailError && <p role="alert" className="LcsVirus-error">{this.detailError}</p>}
    </section>;
  }
}
