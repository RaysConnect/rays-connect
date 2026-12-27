export type UsagePeriod='day'|'month'|'total';
export function mergeUserUsage(users:any[],usage:any[]) {
 const byId=new Map(usage.map(row=>[row.user_id,row]));
 return users.map(user=>{const row=byId.get(user.id);return {...user,day_bytes:row?.day_bytes??null,month_bytes:row?.month_bytes??null,tracking_since:row?.tracking_since??null};});
}
export function selectedUsage(user:any,period:UsagePeriod):number|null {
 const value=period==='total'?user.used_bytes:period==='day'?user.day_bytes:user.month_bytes;
 return typeof value==='number'&&Number.isFinite(value)&&value>=0?value:null;
}
