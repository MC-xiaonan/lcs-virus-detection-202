import app from 'flarum/forum/app';
import ScanPage from './ScanPage';

app.initializers.add('mc-xiaonan-lcs-virus-detection-202', () => {
  app.routes['virus-detection'] = { path: '/virus-detection', component: ScanPage };
});
