export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  ACCESS_TEAM_DOMAIN?: string; // e.g. myteam.cloudflareaccess.com
  ACCESS_AUD?: string; // Access application AUD tag
  AUTH_DISABLED?: string; // "true" only in local .dev.vars
  TELEGRAM_BOT_TOKEN?: string;
  TELEGRAM_CHAT_ID?: string;
  APP_URL?: string;
  GH_REPO?: string; // owner/repo whose fetch workflow the cron dispatches
  GH_REF?: string; // branch to run it on (default main)
  GH_DISPATCH_TOKEN?: string; // fine-grained PAT, this repo only, Actions: read and write
  STALE_HOURS?: string; // alert when a source has not succeeded for this long (default 6)
}
