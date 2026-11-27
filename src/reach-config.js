'use strict';
module.exports = {
  prefix: 'zovoDroidview',
  triesKey: 'zovoDroidview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditAndroidConfig', title: 'Audit Android security', command: 'zovoDroidview.auditAndroidConfig' },
    { id: 'diffAndroidConfigs', title: 'Compare two Android configs', command: 'zovoDroidview.diffAndroidConfigs' },
    { id: 'exportAndroidInventory', title: 'Export Android config inventory', command: 'zovoDroidview.exportAndroidInventory' },
  ],
};
