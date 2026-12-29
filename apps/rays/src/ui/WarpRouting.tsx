import {useEffect, useState} from 'react';

type Config = {revision:number; enabled:boolean; rules:string[]};
type Status = {config:Config; proxy_ready:boolean; warp_connection_attempts:number};
type Request = <T>(path:string, init?:RequestInit)=>Promise<T>;

export default function WarpRouting({request,lang}:{request:Request;lang:'en'|'fa'}) {
    const text=(en:string,fa:string)=>lang==='fa'?fa:en;
    const [config,setConfig]=useState<Config|null>(null);
    const [rules,setRules]=useState('');
    const [ready,setReady]=useState<boolean|null>(null);
    const [attempts,setAttempts]=useState(0);
    const [busy,setBusy]=useState(false);
    const [error,setError]=useState('');
    const [saved,setSaved]=useState(false);
    const apply=(status:Status)=>{
        setConfig(status.config);setRules(status.config.rules.join('\n'));
        setReady(status.proxy_ready);setAttempts(status.warp_connection_attempts);
    };
    useEffect(()=>{
        let active=true;
        request<Status>('/routing/warp').then(status=>{if(active)apply(status);})
            .catch(()=>{if(active)setError(text('Server routing is unavailable. Update the server and sign in as administrator.','مسیریابی سرور در دسترس نیست. سرور را به‌روز کنید و با حساب مدیر وارد شوید.'));});
        return()=>{active=false;};
    },[request,lang]);
    const reload=async()=>{
        setBusy(true);setError('');setSaved(false);
        try{apply(await request<Status>('/routing/warp'));}
        catch{setError(text('Could not load server routing.','دریافت مسیریابی سرور ممکن نشد.'));}
        finally{setBusy(false);}
    };
    const save=async(event:React.FormEvent)=>{
        event.preventDefault();if(!config)return;
        setBusy(true);setError('');setSaved(false);
        try{
            const next=await request<Config>('/routing/warp',{method:'PUT',body:JSON.stringify({
                ...config,rules:rules.split(/\r?\n/).map(rule=>rule.trim()).filter(Boolean),
            })});
            setConfig(next);setRules(next.rules.join('\n'));setSaved(true);
        }catch{setError(text('Could not save. Check the rules, or reload if another administrator changed them.','ذخیره نشد. قوانین را بررسی کنید؛ اگر مدیر دیگری آن‌ها را تغییر داده، دوباره بارگیری کنید.'));}
        finally{setBusy(false);}
    };
    return <section className="panel overview-panel warp-routing" aria-label={text('Server WARP routing','مسیریابی WARP سرور')}>
        <div className="panel-title"><div><h2>{text('Server WARP routing','مسیریابی WARP سرور')}</h2>
            <p>{text('Choose which destinations leave your server through Cloudflare WARP.','مقصدهایی را انتخاب کنید که از سرور با Cloudflare WARP خارج شوند.')}</p></div>
            <button type="button" className="inline-action" disabled={busy} onClick={()=>void reload()}>{text('Reload','بارگیری مجدد')}</button></div>
        {error&&<p className="server-error" role="alert">{error}</p>}
        {!config&&!error&&<p>{text('Loading server routing…','در حال دریافت مسیریابی سرور…')}</p>}
        {config&&<form onSubmit={save}>
            <p role="status">{ready===true?text('WARP proxy is responding','پراکسی WARP پاسخ می‌دهد'):text('WARP proxy is unavailable — matching connections will fail','پراکسی WARP در دسترس نیست — اتصال‌های منطبق ناموفق خواهند بود')}</p>
            <label className="warp-toggle"><input type="checkbox" checked={config.enabled} disabled={busy}
                onChange={event=>{setConfig({...config,enabled:event.target.checked});setSaved(false);}}/>
                {text('Enable WARP for listed destinations','فعال‌سازی WARP برای مقصدهای فهرست‌شده')}</label>
            <label>{text('Destinations, one per line','مقصدها، هر کدام در یک خط')}
                <textarea dir="ltr" rows={5} maxLength={12000} value={rules} disabled={busy}
                    placeholder={'flow.google.com\n*.example.com\n203.0.113.0/24'}
                    onChange={event=>{setRules(event.target.value);setSaved(false);}}/></label>
            <p className="field-note">{text('Use exact domains, *.domain for the domain and its subdomains, IP addresses, or CIDRs. Up to 128 unique rules.','از دامنهٔ دقیق، *.domain برای دامنه و زیردامنه‌ها، آدرس IP یا CIDR استفاده کنید. حداکثر ۱۲۸ قانون یکتا.')}</p>
            <p className="field-note">{text('Changes apply to new connections. Other TCP traffic keeps the normal server exit. Matching traffic never falls back if WARP fails.','تغییرات برای اتصال‌های جدید اعمال می‌شوند. ترافیک TCP دیگر از خروجی عادی سرور می‌رود. در صورت خرابی WARP، ترافیک منطبق به خروجی عادی منتقل نمی‌شود.')}</p>
            <p className="field-note">{text('WARP routing supports TCP. While rules are enabled, server UDP is blocked so browsers can fall back to TCP. Domain rules require the client to send the hostname.','مسیریابی WARP از TCP پشتیبانی می‌کند. با فعال بودن قوانین، UDP سرور مسدود می‌شود تا مرورگرها از TCP استفاده کنند. قوانین دامنه نیازمند ارسال نام میزبان از کلاینت هستند.')}</p>
            <div className="warp-actions"><button className="soft-button" type="submit" disabled={busy}>{busy?text('Saving…','در حال ذخیره…'):text('Save server routes','ذخیرهٔ مسیرهای سرور')}</button>
                {saved&&<span role="status">{text('Saved on the server','روی سرور ذخیره شد')}</span>}</div>
            <small>{text(`${attempts.toLocaleString()} matching connection attempts since server start`,`تلاش‌های اتصال منطبق از شروع سرور: ${attempts.toLocaleString('fa-IR')}`)}</small>
        </form>}
    </section>;
}
