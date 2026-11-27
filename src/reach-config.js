'use strict';
module.exports = {
  prefix: 'zovoRubyview',
  triesKey: 'zovoRubyview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditRubyConfig', title: 'Audit Ruby & Rails security', command: 'zovoRubyview.auditRubyConfig' },
    { id: 'diffRubyConfigs', title: 'Compare two Ruby & Rails configs', command: 'zovoRubyview.diffRubyConfigs' },
    { id: 'exportRubyInventory', title: 'Export Ruby & Rails inventory', command: 'zovoRubyview.exportRubyInventory' },
  ],
};
