import {createClient} from "@supabase/supabase-js";
import type {VercelRequest,VercelResponse} from "@vercel/node";
import {createHmac} from "node:crypto";

export default async function handler(req:VercelRequest,res:VercelResponse){
  const origin=req.headers.origin;
  const fail=(status:number,error:string)=>res.status(status).json({error});
  res.setHeader("Cache-Control","no-store");
  if(origin && ["http://localhost:1420","http://tauri.localhost","https://tauri.localhost"].includes(origin)){
    res.setHeader("Access-Control-Allow-Origin",origin);
    res.setHeader("Vary","Origin");
    res.setHeader("Access-Control-Allow-Headers","Content-Type");
    res.setHeader("Access-Control-Allow-Methods","POST, OPTIONS");
  }
  if(req.method==="OPTIONS")return res.status(204).end();
  if(req.method!=="POST")return fail(405,"Используйте POST");
  try{
    const {SUPABASE_URL:url,SUPABASE_ANON_KEY:key,SUPABASE_SERVICE_ROLE_KEY:service,HWID_SECRET:secret}=process.env;
    if(!url||!key||!service||!secret)return fail(503,"Сервер ещё не настроен");
    const {action,email,password,nickname,hwid,refresh_token}=req.body??{};
    if(typeof hwid!=="string"||!/^[a-f0-9]{64}$/.test(hwid))return fail(400,"Ошибка HWID");
    const options={auth:{persistSession:false,autoRefreshToken:false}};
    const {auth}=createClient(url,key,options);
    const db=createClient(url,service,options);
    const device=createHmac("sha256",secret).update(hwid).digest("hex");
    if(action==="verify"||action==="admin"){
      const token=req.body.access_token;
      if(typeof token!=="string"||!token)return fail(401,"Войдите в аккаунт заново");
      const {data:{user}}=await auth.getUser(token);
      if(!user)return fail(401,"Войдите в аккаунт заново");
      const {data:p}=await db.from("profiles").select("id,uid,nickname,role,hwid_tail")
        .eq("id",user.id).eq("banned",false).eq("hwid_hash",device).single();
      if(!p)return fail(403,"Доступ запрещён");
      if(action==="verify")return res.json({profile:p});
      const {op,target,value,page}=req.body;
      const {data,error}=await db.rpc("nfr_admin",{actor:user.id,device,op,target:target||null,val:String(value??""),pg:Number(page||0)});
      if(error)return fail(403,error.code==="23505"?"UID занят":"Действие недоступно");
      return res.json(data);
    }
    let result;
    if(action==="refresh"&&typeof refresh_token==="string"){
      result=await auth.refreshSession({refresh_token});
    }else if(["login","register"].includes(action)){
      if(typeof email!=="string"||typeof password!=="string"||password.length<8||password.length>128)return fail(400,"Проверьте почту и пароль");
      if(action==="register"){
        if(typeof nickname!=="string"||!/^[A-Za-z0-9_]{3,16}$/.test(nickname))return fail(400,"Ник должен содержать 3–16 латинских букв, цифр или _");
        result=await auth.signUp({email,password,options:{data:{nickname}}});
        if(!result.error&&!result.data.session)return fail(409,"Подтвердите почту и войдите в аккаунт");
      }else result=await auth.signInWithPassword({email,password});
    }else return fail(400,"Неверный запрос");
    const {user,session}=result.data;
    if(result.error||!user||!session)return fail(401,"Проверьте данные для входа или войдите заново");
    const {data,error}=await db.rpc("nfr_login",{
      uid:user.id,nick:user.user_metadata.nickname??"",
      device:createHmac("sha256",secret).update(hwid).digest("hex"),
      tail:(BigInt("0x"+hwid)%10000n).toString().padStart(4,"0")
    });
    if(error){
      if(error.code==="23505")return fail(409,"Ник занят. Обратитесь к администратору для смены ника");
      if(error.message.includes("MISMATCH"))return fail(403,"Аккаунт привязан к другому устройству");
      if(error.message.includes("BANNED"))return fail(403,"Аккаунт заблокирован");
      return fail(500,"Не удалось получить профиль");
    }
    return res.status(200).json({profile:data,access_token:session.access_token,refresh_token:session.refresh_token});
  }catch{return fail(500,"Ошибка сервера")}
}
