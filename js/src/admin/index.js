import app from 'flarum/admin/app';
import SettingsPage from './SettingsPage';

app.initializers.add('xn-lcs-virus-detection-202', () => {
  app.registry.for('xn-lcs-virus-detection-202').registerPage(SettingsPage);
});
