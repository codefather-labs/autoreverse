import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import AdmZip from 'adm-zip';
import { afterEach, describe, expect, it } from 'vitest';
import { ProjectManager } from '../../src/core/workspace/project-manager.js';

const tempDirs: string[] = [];
const openManagers: ProjectManager[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  for (const pm of openManagers.splice(0)) {
    pm.close();
  }
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('ProjectManager unit tests', () => {
  it('persists, lists, imports, and safely deletes projects (with and without removeFiles)', async () => {
    const root = await makeTempDir('autoreverse-pm-unit-');
    const registryPath = path.join(root, 'projects.json');
    const wsA = path.join(root, 'ws-a');
    const wsB = path.join(root, 'ws-b');

    await fs.mkdir(path.join(wsA, 'app/src/main/java/com/a'), { recursive: true });
    await fs.mkdir(path.join(wsA, '.autoreverse'), { recursive: true });
    await fs.writeFile(path.join(wsA, 'app/src/main/java/com/a/Main.java'), 'class Main {}');
    await fs.writeFile(
      path.join(wsA, '.autoreverse/manifest-summary.json'),
      JSON.stringify({ manifestSummary: { packageName: 'com.a', versionName: '1.2.0' } })
    );
    await fs.mkdir(wsB, { recursive: true });
    await fs.writeFile(path.join(wsB, 'settings.gradle'), "rootProject.name='b'");

    const pm = new ProjectManager({ registryPath, projectsRootDir: root });
    openManagers.push(pm);
    const recA = await pm.importExistingWorkspace(wsA, { apkPath: '/tmp/a.apk', name: 'App A' });
    const recB = await pm.importExistingWorkspace(wsB, { apkPath: '/tmp/b.apk', name: 'App B' });

    const listed = await pm.listProjects();
    expect(listed).toHaveLength(2);
    expect(recA.packageName).toBe('com.a');
    expect(recA.javaFilesCount).toBe(1);

    // Delete without removing disk files
    const delA = await pm.deleteProject(recA.id, { removeFiles: false });
    expect(delA).toEqual({ deleted: true, removedFiles: false });
    expect(fsSync.existsSync(wsA)).toBe(true);

    // Delete WITH removing disk files
    const delB = await pm.deleteProject(recB.id, { removeFiles: true });
    expect(delB).toEqual({ deleted: true, removedFiles: true });
    expect(fsSync.existsSync(wsB)).toBe(false);
    expect(await pm.listProjects()).toEqual([]);
  });

  it('exports clean project ZIP excluding .work and .autoreverse-backup', async () => {
    const root = await makeTempDir('autoreverse-pm-zip-');
    const ws = path.join(root, 'ws');
    await fs.mkdir(path.join(ws, 'app/src/main/java/com/demo'), { recursive: true });
    await fs.mkdir(path.join(ws, '.work/jadx'), { recursive: true });
    await fs.mkdir(path.join(ws, '.autoreverse-backup'), { recursive: true });
    await fs.writeFile(path.join(ws, 'settings.gradle'), "rootProject.name='demo'");
    await fs.writeFile(path.join(ws, 'app/src/main/java/com/demo/App.java'), 'class App {}');
    await fs.writeFile(path.join(ws, '.work/jadx/temp.txt'), 'skip');
    await fs.writeFile(path.join(ws, '.autoreverse-backup/snap.json'), 'skip');

    const pm = new ProjectManager({
      registryPath: path.join(root, 'projects.json'),
      projectsRootDir: root,
    });
    openManagers.push(pm);
    const rec = await pm.importExistingWorkspace(ws, { name: 'Demo' });
    const zipDest = path.join(root, 'out', 'demo.zip');
    const exported = await pm.exportProjectZip(rec.id, zipDest);

    expect(exported.fileCount).toBe(2);
    const zip = new AdmZip(zipDest);
    const names = zip.getEntries().map((e) => e.entryName).sort();
    expect(names).toEqual(['app/src/main/java/com/demo/App.java', 'settings.gradle']);
  });
});
