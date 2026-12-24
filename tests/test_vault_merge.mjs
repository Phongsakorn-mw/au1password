// usage: node tests/test_vault_merge.mjs
import assert from "node:assert/strict";
import test from "node:test";
import "../app/assets/vault-merge.js";

const { mergeVaults } = globalThis.VaultMerge;
const item = (id, title, updated_at = 1, extra = {}) => ({ id, title, updated_at, ...extra });
const vault = (...items) => ({ version: 1, items, folders: [] });
const merge = (base, mine, theirs) => mergeVaults({ base, mine, theirs, copyOf: i => ({ ...i, id: `${i.id}-copy`, title: `${i.title} (copy)` }) });
const titles = result => result.vault.items.map(i => i.title).sort();

test("edits to different items are both kept", () => {
  const base = vault(item(1, "a"), item(2, "b"));
  const merged = merge(base, vault(item(1, "a mine", 2), item(2, "b")), vault(item(1, "a"), item(2, "b theirs", 2)));
  assert.deepEqual(titles(merged), ["a mine", "b theirs"]);
  assert.equal(merged.copies.length, 0);
});

test("two edits of one item keep both versions, the newer one in place", () => {
  const merged = merge(vault(item(1, "a")), vault(item(1, "older", 2)), vault(item(1, "newer", 3)));
  assert.deepEqual(titles(merged), ["newer", "older (copy)"]);
  assert.equal(merged.vault.items.find(i => i.title === "newer").id, 1);
});

test("a deletion counts only when the other side left the item alone", () => {
  const base = vault(item(1, "a"), item(2, "b"));
  assert.deepEqual(titles(merge(base, vault(item(2, "b")), base)), ["b"]);
  assert.deepEqual(titles(merge(base, base, vault(item(2, "b")))), ["b"]);
  assert.deepEqual(titles(merge(base, vault(item(2, "b")), vault(item(1, "a edited", 2), item(2, "b")))), ["a edited", "b"]);
});

test("without a common version nothing is deleted and nothing is dropped", () => {
  const merged = merge(null, vault(item(1, "mine", 2), item(2, "only here")), vault(item(1, "theirs", 1), item(3, "only there")));
  assert.deepEqual(titles(merged), ["mine", "only here", "only there", "theirs (copy)"]);
});

test("starring on one side, moving or editing on the other: both apply, no copy", () => {
  const base = vault(item(1, "a", 1, { favorite: false, folder: "" }));
  const starred = vault(item(1, "a", 1, { favorite: true, folder: "" }));
  for (const theirs of [item(1, "a", 2, { favorite: false, folder: "Work" }), item(1, "a edited", 2, { favorite: false, folder: "" })]) {
    const merged = merge(base, starred, vault(theirs));
    assert.equal(merged.copies.length, 0);
    assert.deepEqual(merged.vault.items, [{ ...theirs, favorite: true }]);
  }
});

test("items without an id survive", () => {
  const legacy = { title: "no id", password: "x" };
  assert.deepEqual(titles(merge(null, vault(legacy), vault(legacy, item(1, "a")))), ["a", "no id"]);
});

test("folders and unknown fields follow whichever side changed them", () => {
  const base = { ...vault(), folders: ["Old", "Work"], future: { a: 1 } };
  const { vault: merged } = merge(base, { ...base, folders: ["Work", "Mine"] }, { ...base, folders: ["Old", "Work", "Theirs"], future: { a: 2 } });
  assert.deepEqual(merged.folders.sort(), ["Mine", "Theirs", "Work"]);
  assert.deepEqual(merged.future, { a: 2 });
});
