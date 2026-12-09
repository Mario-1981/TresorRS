import type { VaultFolder } from '../types';

/**
 * Returns the set of folder IDs belonging to a folder's subtree.
 * For the virtual root folder ("Allgemein"), only its own ID is returned so top-level
 * folders are not treated as children of "Allgemein".
 */
export function getFolderSubtreeIds(folders: VaultFolder[], folderId: string): Set<string> {
  const result = new Set<string>();
  const target = folders.find((f) => f.id === folderId);
  if (!target) return result;
  result.add(target.id);
  if (target.isRoot) return result;

  const byParent = new Map<string, string[]>();
  for (const f of folders) {
    if (!f.parentId || f.isRoot) continue;
    const list = byParent.get(f.parentId) || [];
    list.push(f.id);
    byParent.set(f.parentId, list);
  }

  const stack = [target.id];
  while (stack.length > 0) {
    const current = stack.pop()!;
    const children = byParent.get(current);
    if (!children) continue;
    for (const childId of children) {
      if (!result.has(childId)) {
        result.add(childId);
        stack.push(childId);
      }
    }
  }
  return result;
}

/**
 * Returns all non-root ancestor folder IDs of the given folder (closest parent first).
 * Does not include the folder itself or the virtual root folder.
 */
export function getFolderAncestorIds(folders: VaultFolder[], folderId: string): string[] {
  const byId = new Map(folders.map((f) => [f.id, f]));
  const ancestors: string[] = [];
  const seen = new Set<string>([folderId]);
  let current = byId.get(folderId);
  while (current?.parentId) {
    if (seen.has(current.parentId)) break;
    seen.add(current.parentId);
    const parent = byId.get(current.parentId);
    if (!parent || parent.isRoot) break;
    ancestors.push(parent.id);
    current = parent;
  }
  return ancestors;
}
