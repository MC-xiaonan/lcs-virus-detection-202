import app from 'flarum/admin/app';
import ExtensionPage from 'flarum/admin/components/ExtensionPage';
import Button from 'flarum/common/components/Button';
import LoadingIndicator from 'flarum/common/components/LoadingIndicator';

const FIELDS = {
  max_mb: ['文件上限（MB）', '上传文件的大小限制。'],
  cache_hours: ['缓存时长（小时）', '相同文件哈希的报告缓存时间。'],
  vt_minute: ['VirusTotal 每分钟配额', '服务器全局请求上限。'],
  vt_day: ['VirusTotal 每日配额', '服务器全局请求上限。'],
  md_minute: ['MetaDefender 每分钟配额', '服务器全局请求上限。'],
  md_day: ['MetaDefender 每日配额', '服务器全局请求上限。'],
  user_day: ['每用户每日提交上限', '限制登录用户每天提交的次数。'],
  ip_day: ['每 IP 每日提交上限', '限制同一 IP 每天提交的次数。'],
};
const PROVIDERS = { virustotal: 'VirusTotal', metadefender: 'MetaDefender' };
const errorText = (error) => error?.response?.errors?.[0]?.detail || error?.response?.error || error?.message || '请求失败，请稍后重试。';

export default class SettingsPage extends ExtensionPage {
  oninit(vnode) {
    super.oninit(vnode);
    this.loading = true;
    this.saving = false;
    this.removed = false;
    this.error = '';
    this.success = '';
    this.settings = {};
    this.configured = {};
    this.keys = { virustotal: '', metadefender: '' };
    this.clearKeys = { virustotal: false, metadefender: false };
    this.load();
  }

  onremove(vnode) {
    this.removed = true;
    // Drop secret input references when leaving the settings screen.
    this.keys = { virustotal: '', metadefender: '' };
    super.onremove(vnode);
  }

  api(options = {}) {
    return app.request({ url: app.forum.attribute('apiUrl') + '/lcs-admin/config', ...options });
  }

  async load() {
    this.loading = true;
    this.error = '';
    try {
      const result = await this.api();
      if (!this.removed) {
        this.settings = { ...result.settings };
        this.configured = result.keys || {};
      }
    } catch (error) {
      if (!this.removed) this.error = errorText(error);
    } finally {
      if (!this.removed) { this.loading = false; m.redraw(); }
    }
  }

  async save(event) {
    event.preventDefault();
    if (this.saving) return;
    this.error = '';
    this.success = '';
    const settings = { mode: this.settings.mode };
    for (const key of Object.keys(FIELDS)) {
      const value = String(this.settings[key] ?? '').trim();
      if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))) {
        this.error = `${FIELDS[key][0]}必须为非负整数；具体范围由服务器校验。`;
        return;
      }
      settings[key] = Number(value);
    }
    const keys = {};
    for (const key of Object.keys(PROVIDERS)) {
      if (this.clearKeys[key]) keys[key] = null;
      else if (this.keys[key].trim()) keys[key] = this.keys[key].trim();
    }
    this.saving = true;
    try {
      await this.api({ method: 'POST', body: { settings, keys } });
      if (this.removed) return;
      this.keys = { virustotal: '', metadefender: '' };
      this.clearKeys = { virustotal: false, metadefender: false };
      this.success = '配置已保存。API 密钥不会回显。';
      await this.load();
    } catch (error) {
      if (!this.removed) this.error = errorText(error);
    } finally {
      if (!this.removed) { this.saving = false; m.redraw(); }
    }
  }

  content() {
    return <div className="container LcsVirus-admin"><div className="LcsVirus-card">
      <h2>病毒检测配置</h2>
      <p className="helpText">前台地址：/virus-detection。不会自动添加导航链接。记录保留 15 天。配额、模式和文件大小的最终有效范围由服务器校验。</p>
      {this.error && <p role="alert" className="LcsVirus-error">{this.error}</p>}
      {this.success && <p role="status" className="LcsVirus-success">{this.success}</p>}
      {this.loading ? <LoadingIndicator /> : <form onsubmit={(event) => this.save(event)}>
        <fieldset disabled={this.saving}>
          <div className="Form-group"><label for="lcs-mode">检测模式</label><select id="lcs-mode" className="FormControl" required value={this.settings.mode || 'random'} onchange={(event) => { this.settings.mode = event.target.value; }}><option value="random">随机选择一个可用服务商</option><option value="both">同时使用两个服务商</option></select><p className="helpText">随机模式节省配额；双服务商模式提供更完整的检测结果。</p></div>
          <div className="LcsVirus-settingGrid">{Object.entries(FIELDS).map(([key, [label, hint]]) => <div className="Form-group" key={key}><label for={`lcs-${key}`}>{label}</label><input id={`lcs-${key}`} type="number" min="0" step="1" required className="FormControl" value={this.settings[key] ?? ''} oninput={(event) => { this.settings[key] = event.target.value; }} /><p className="helpText">{hint}</p></div>)}</div>
          <h3>服务商 API 密钥</h3><p className="helpText">密钥仅发送至本站服务器，不会通过配置接口读取。留空保持不变；勾选「清除」才会删除已有密钥。</p>
          {Object.entries(PROVIDERS).map(([key, label]) => <div className="Form-group" key={key}><label for={`lcs-key-${key}`}>{label} · {this.configured[key] ? '已配置' : '未配置'}</label><input id={`lcs-key-${key}`} type="password" className="FormControl" autocomplete="new-password" spellcheck="false" value={this.keys[key]} disabled={this.clearKeys[key]} placeholder="留空保持原密钥" oninput={(event) => { this.keys[key] = event.target.value; }} /><label className="LcsVirus-clearKey"><input type="checkbox" checked={this.clearKeys[key]} onchange={(event) => { this.clearKeys[key] = event.target.checked; if (event.target.checked) this.keys[key] = ''; }} /> 清除 {label} 密钥（保存后生效）</label></div>)}
          <Button type="submit" className="Button Button--primary" loading={this.saving}>保存配置</Button>
          <Button className="Button Button--link" disabled={this.saving} onclick={() => this.load()}>重新读取</Button>
        </fieldset>
      </form>}
    </div></div>;
  }
}
