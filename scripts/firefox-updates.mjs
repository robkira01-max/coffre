// Génère le manifeste de mises à jour Firefox (update_url) à partir des releases GitHub « ext-v* ».
// Usage : gh api repos/OWNER/REPO/releases --paginate | node scripts/firefox-updates.mjs > public/firefox-updates.json
const FIREFOX_ID = 'coffre@robkira01-max.github.io';

export function buildUpdates(releases) {
  const updates = releases
    .filter((r) => !r.draft && !r.prerelease && /^ext-v\d+\.\d+\.\d+$/.test(r.tag_name))
    .map((r) => {
      const asset = (r.assets || []).find((a) => a.name === 'coffre-firefox.xpi');
      if (!asset || !asset.browser_download_url?.startsWith('https://github.com/')) return null;
      const u = { version: r.tag_name.slice(5), update_link: asset.browser_download_url };
      // Empreinte publiée par GitHub : Firefox refuse un fichier qui ne correspond pas.
      if (/^sha256:[0-9a-f]{64}$/.test(asset.digest || '')) u.update_hash = asset.digest;
      return u;
    })
    .filter(Boolean)
    .sort((a, b) => a.version.localeCompare(b.version, 'en', { numeric: true }));
  return { addons: { [FIREFOX_ID]: { updates } } };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  let input = '';
  for await (const chunk of process.stdin) input += chunk;
  // --paginate concatène plusieurs tableaux JSON : « ][ » -> « , »
  const releases = input.trim() ? JSON.parse(input.trim().replace(/\]\s*\[/g, ',')) : [];
  process.stdout.write(JSON.stringify(buildUpdates(releases), null, 2) + '\n');
}
