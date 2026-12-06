import app from 'flarum/admin/app';
import SettingsPage from './SettingsPage';

app.initializers.add('mc-xiaonan-lcs-virus-detection-202', () => {
  app.registry.for('mc-xiaonan-lcs-virus-detection-202').registerPage(SettingsPage);
});
