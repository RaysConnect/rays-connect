export type WorkerAccount = {
  account_id: string; label: string; primary: boolean; enabled?: boolean; origin: string | null;
  state: string; checked_at: number | null; retry_at: number | null;
  used_today: number | null; remaining_today: number | null; daily_limit: number | null;
  usage_state: string; usage_updated_at: number | null; usage_day: number; resets_at: number;
};
export type WorkerAccounts = { accounts: WorkerAccount[]; max_accounts: number; server_time: number };
export function resetCountdown(reset: number, now: number): string {
  const seconds = Math.max(0, Math.ceil(reset - now));
  return `${Math.floor(seconds / 3600).toString().padStart(2,'0')}:${Math.floor(seconds / 60 % 60).toString().padStart(2,'0')}:${(seconds % 60).toString().padStart(2,'0')}`;
}
export function dailyUsage(account: WorkerAccount, now: number) {
  // Cached data from yesterday must never appear as today's available allowance.
  const current = account.usage_day === Math.floor(now / 86400) * 86400;
  const used = current ? account.used_today : null;
  return { used, remaining: current ? account.remaining_today : null,
    fraction: used !== null && account.daily_limit ? Math.min(1,Math.max(0,used / account.daily_limit)) : null,
    stale: used === null || !current || account.usage_state !== 'ok' || account.usage_updated_at === null || now-account.usage_updated_at > 300 };
}
export function combinedUsage(accounts: WorkerAccount[], now: number) {
  const rows=accounts.map(account=>dailyUsage(account,now));
  const known=rows.filter(row=>row.used!==null).length;
  const uncapped=accounts.some(account=>account.daily_limit===null);
  return {
    used:rows.reduce((sum,row)=>sum+(row.used??0),0),
    remaining:known===accounts.length&&!uncapped?rows.reduce((sum,row)=>sum+(row.remaining??0),0):null,
    allowance:uncapped?null:accounts.reduce((sum,account)=>sum+(account.daily_limit??0),0),
    known,total:accounts.length,uncapped,stale:rows.some(row=>row.stale),
  };
}
