// Merging two versions of a decrypted vault. Whatever either side wrote is still there afterwards:
// when both changed the same item, the older version stays as a copy next to the newer one.
(function (root) {
  "use strict";

  const ORGANISING = new Set(["updated_at", "favorite", "folder", "archived", "trashed", "trashed_at"]);
  const SPECIAL = new Set(["version", "items", "folders", "created_at", "updated_at"]);

  function canonical(value, skip) {
    if (Array.isArray(value)) return `[${value.map(v => canonical(v)).join()}]`;
    if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
    const keys = Object.keys(value).filter(k => value[k] !== undefined && !skip?.has(k)).sort();
    return `{${keys.map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join()}}`;
  }

  const same = (a, b) => (a === undefined || b === undefined ? a === b : canonical(a) === canonical(b));
  const changedAt = item => Math.max(Number(item.updated_at) || 0, Number(item.trashed_at) || 0);
  const itemKey = item => (item.id ? `id:${item.id}` : `raw:${canonical(item)}`);
  const itemsByKey = vault => new Map((Array.isArray(vault?.items) ? vault.items : []).filter(Boolean).map(i => [itemKey(i), i]));

  function mergeItem(base, mine, theirs, keepCopy) {
    if (same(mine, theirs) || same(theirs, base)) return mine;
    if (same(mine, base)) return theirs;
    if (!mine || !theirs) return mine || theirs;
    const [newer, older] = changedAt(mine) >= changedAt(theirs) ? [mine, theirs] : [theirs, mine];
    const content = item => item && canonical(item, ORGANISING);
    const onlyOlderEdited = content(newer) === content(base);
    if (!onlyOlderEdited && content(older) !== content(base) && content(older) !== content(newer)) keepCopy(older);
    const merged = { ...(onlyOlderEdited ? older : newer) };
    for (const field of ORGANISING) {
      const value = base && same(newer[field], base[field]) ? older[field] : newer[field];
      if (value === undefined) delete merged[field];
      else merged[field] = value;
    }
    return merged;
  }

  function mergeFolders(base, mine, theirs) {
    const [had, here, there] = [base, mine, theirs].map(v => new Set(Array.isArray(v?.folders) ? v.folders : []));
    return [...new Set([...here, ...there])].filter(f => !had.has(f) || (here.has(f) && there.has(f)));
  }

  /**
   * base is the last version both sides had, or null when unknown: then nothing counts as deleted.
   * copyOf(item) returns the item that keeps the older of two clashing versions.
   * Returns { vault, copies }, copies being the items that were kept twice.
   */
  function mergeVaults({ base, mine, theirs, copyOf }) {
    const [had, here, there] = [base, mine, theirs].map(itemsByKey);
    const items = [], copies = [];
    for (const key of new Set([...here.keys(), ...there.keys()])) {
      const merged = mergeItem(had.get(key), here.get(key), there.get(key), older => copies.push(copyOf(older)));
      if (merged) items.push(merged);
    }
    const vault = { ...theirs, ...mine };
    for (const name of Object.keys(vault)) {
      if (!SPECIAL.has(name) && theirs?.[name] !== undefined && (same(mine?.[name], base?.[name]) || mine?.[name] === undefined)) {
        vault[name] = theirs[name];
      }
    }
    vault.items = [...items, ...copies];
    vault.folders = mergeFolders(base, mine, theirs);
    return { vault, copies };
  }

  /** A file can open with the right key and still hold no vault. Such a file must not replace one. */
  function isVault(vault) {
    const isObject = value => value !== null && typeof value === "object" && !Array.isArray(value);
    return isObject(vault) && Array.isArray(vault.items) && vault.items.every(isObject)
      && (vault.folders == null || (Array.isArray(vault.folders) && vault.folders.every(name => typeof name === "string")));
  }

  root.VaultMerge = { mergeVaults, isVault };
})(typeof window === "undefined" ? globalThis : window);
