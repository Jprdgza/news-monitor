// The app menu. Built explicitly so Electron's default menu, with Reload and Toggle Developer
// Tools, never ships (NM-25). Pure apart from the types, so the template can be unit-tested.
import type { MenuItemConstructorOptions } from 'electron';

export function appMenuTemplate(o: { isPackaged: boolean; appName: string; openSettings: () => void; about: () => void }): MenuItemConstructorOptions[] {
  const template: MenuItemConstructorOptions[] = [
    {
      label: o.appName,
      submenu: [
        { label: `About ${o.appName}`, click: o.about },
        { type: 'separator' },
        { label: 'Settings…', accelerator: 'CommandOrControl+,', click: o.openSettings },
        { type: 'separator' },
        { role: 'hide' },
        { role: 'hideOthers' },
        { role: 'unhide' },
        { type: 'separator' },
        { role: 'quit' },
      ],
    },
    {
      label: 'Edit',
      submenu: [{ role: 'undo' }, { role: 'redo' }, { type: 'separator' }, { role: 'cut' }, { role: 'copy' }, { role: 'paste' }, { role: 'selectAll' }],
    },
    {
      label: 'Window',
      submenu: [{ role: 'minimize' }, { role: 'close' }, { role: 'togglefullscreen' }],
    },
  ];
  // Development builds only: a console in the app's own window could reach window.api.
  if (!o.isPackaged) template.splice(2, 0, { label: 'View', submenu: [{ role: 'reload' }, { role: 'forceReload' }, { role: 'toggleDevTools' }] });
  return template;
}
