import { createClient } from "@supabase/supabase-js";

type UserRecord = {
  id: string;
  login: string;
  name: string;
  avatar: string | null;
  role: string;
  banned: boolean;
  salt: string;
  password_hash: string;
  created_at: string;
};

type PublicUserRecord = Pick<
  UserRecord,
  "id" | "login" | "name" | "avatar" | "role" | "banned" | "created_at"
>;

const supabaseUrl = Deno.env.get("SUPABASE_URL") || "";
const supabaseKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
const supabase = createClient(
  supabaseUrl || "http://127.0.0.1",
  supabaseKey || "missing",
  { auth: { autoRefreshToken: false, persistSession: false } },
);
const allowedOrigin = Deno.env.get("ALLOWED_ORIGIN") || "";
const allowedLocalOrigins = new Set([
  "http://localhost:8080",
  "http://127.0.0.1:8080",
  "http://localhost:8888",
  "http://127.0.0.1:8888",
]);
const sessionLifetimeMs = 30 * 24 * 60 * 60 * 1000;

function isAllowedOrigin(origin: string): boolean {
  return !origin || origin === allowedOrigin || allowedLocalOrigins.has(origin);
}

function corsHeaders(origin: string): Record<string, string> {
  const headers: Record<string, string> = {
    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, apikey, Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
  if (origin && isAllowedOrigin(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

function jsonResponse(
  status: number,
  value: unknown,
  origin: string,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      ...corsHeaders(origin),
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

function randomHex(byteLength: number): string {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

async function hashPassword(
  password: string,
  salt = randomHex(16),
): Promise<{ salt: string; hash: string }> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: new TextEncoder().encode(salt),
      iterations: 120000,
      hash: "SHA-512",
    },
    key,
    512,
  );
  const hash = Array.from(
    new Uint8Array(bits),
    (byte) => byte.toString(16).padStart(2, "0"),
  ).join("");
  return { salt, hash };
}

async function verifyPassword(
  password: string,
  user: UserRecord,
): Promise<boolean> {
  const actual = await hashPassword(password, user.salt);
  if (actual.hash.length !== user.password_hash.length) return false;
  let difference = 0;
  for (let index = 0; index < actual.hash.length; index += 1) {
    difference |= actual.hash.charCodeAt(index) ^
      user.password_hash.charCodeAt(index);
  }
  return difference === 0;
}

function publicUser(user: PublicUserRecord) {
  return {
    id: user.id,
    login: user.login,
    name: user.name,
    avatar: user.avatar || "",
    role: user.role,
    banned: user.banned,
    createdAt: user.created_at,
  };
}

async function tokenHash(token: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token),
  );
  return Array.from(
    new Uint8Array(digest),
    (byte) => byte.toString(16).padStart(2, "0"),
  ).join("");
}

function makeId(prefix: string): string {
  return `${prefix}-${Date.now()}-${randomHex(6)}`;
}

async function ensureAdmin(): Promise<void> {
  const { data: existing, error: lookupError } = await supabase
    .from("users")
    .select("id")
    .eq("role", "admin")
    .limit(1);
  if (lookupError) throw lookupError;
  if (existing?.length) return;

  const login = Deno.env.get("ADMIN_LOGIN")?.trim().toLowerCase();
  const password = Deno.env.get("ADMIN_PASSWORD");
  if (!login || !password || password.length < 12) {
    throw new Error(
      "Set ADMIN_LOGIN and an ADMIN_PASSWORD of at least 12 characters.",
    );
  }
  const credentials = await hashPassword(password);
  const { error } = await supabase.from("users").insert({
    id: makeId("admin"),
    login,
    name: "Администратор",
    avatar: "",
    role: "admin",
    banned: false,
    salt: credentials.salt,
    password_hash: credentials.hash,
  });
  if (error) throw error;
}

async function getSession(request: Request): Promise<UserRecord | null> {
  const authorization = request.headers.get("authorization") || "";
  const tokenMatch = authorization.match(/^Bearer\s+([a-f0-9]{64})$/i);
  if (!tokenMatch) return null;

  const token = tokenMatch[1];
  const { data: session, error: sessionError } = await supabase
    .from("sessions")
    .select("user_id,created_at")
    .eq("token", await tokenHash(token))
    .maybeSingle();
  if (sessionError) throw sessionError;
  if (!session) return null;
  if (Date.now() - new Date(session.created_at).getTime() > sessionLifetimeMs) {
    await supabase.from("sessions").delete().eq(
      "token",
      await tokenHash(token),
    );
    return null;
  }

  const { data: user, error } = await supabase
    .from("users")
    .select("*")
    .eq("id", session.user_id)
    .maybeSingle();
  if (error) throw error;
  return user && !user.banned ? user as UserRecord : null;
}

async function requireUser(
  request: Request,
  origin: string,
): Promise<{ user: UserRecord } | { response: Response }> {
  const user = await getSession(request);
  if (!user) {
    return { response: jsonResponse(401, { error: "Требуется вход" }, origin) };
  }
  return { user };
}

async function readJson(request: Request): Promise<Record<string, unknown>> {
  const body = await request.json();
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new Error("INVALID_JSON");
  }
  return body as Record<string, unknown>;
}

function pathForRequest(request: Request): string {
  return new URL(request.url).pathname
    .replace(/^\/functions\/v1\/api(?=\/|$)/, "")
    .replace(/^\/api(?=\/|$)/, "") || "/";
}

function extensionOf(name: string): string {
  return name.match(/\.[a-z0-9]+$/i)?.[0].toLowerCase() || "";
}

function publicMediaUrl(path: string): string {
  return supabase.storage.from("media").getPublicUrl(path).data.publicUrl;
}

function imageExtension(extension: string): boolean {
  return [".jpg", ".jpeg", ".png", ".webp", ".gif"].includes(extension);
}

function videoExtension(extension: string): boolean {
  return [".mp4", ".webm", ".mov", ".m4v"].includes(extension);
}

async function createMediaUpload(
  request: Request,
  user: UserRecord,
  origin: string,
): Promise<Response> {
  const body = await readJson(request);
  const kind = String(body.kind || "");
  const fileName = String(body.fileName || "");
  const size = Number(body.size);
  const extension = extensionOf(fileName);
  const isImage = imageExtension(extension);
  const isVideo = videoExtension(extension);
  const validKind = kind === "avatar" || kind === "story" || kind === "reel";

  if (!validKind || !fileName || !Number.isFinite(size) || size <= 0) {
    return jsonResponse(400, { error: "Некорректные данные файла" }, origin);
  }
  if (kind === "avatar" && (!isImage || size > 5 * 1024 * 1024)) {
    return jsonResponse(413, {
      error: "Аватар: JPG, PNG, WebP или GIF, не больше 5 МБ",
    }, origin);
  }
  if (
    kind === "story" &&
    ((!isImage && !isVideo) || size > (isImage ? 15 : 50) * 1024 * 1024)
  ) {
    return jsonResponse(413, {
      error: "Фото истории — до 15 МБ, видео — до 50 МБ",
    }, origin);
  }
  if (kind === "reel" && (!isVideo || size > 50 * 1024 * 1024)) {
    return jsonResponse(413, {
      error: "Для рилса выберите видео не больше 50 МБ",
    }, origin);
  }

  const folder = kind === "avatar"
    ? "avatars"
    : kind === "story"
    ? "stories"
    : "reels";
  const path = `${folder}/${user.id}/${Date.now()}-${randomHex(8)}${extension}`;
  const { data, error } = await supabase.storage.from("media")
    .createSignedUploadUrl(path, {
      upsert: false,
    });
  if (error) throw error;
  return jsonResponse(200, { path, signedUrl: data.signedUrl }, origin);
}

async function mediaObjectExists(path: string): Promise<boolean> {
  const lastSlash = path.lastIndexOf("/");
  const folder = path.slice(0, lastSlash);
  const fileName = path.slice(lastSlash + 1);
  const { data, error } = await supabase.storage.from("media").list(folder, {
    search: fileName,
    limit: 10,
  });
  if (error) throw error;
  return (data || []).some((file: { name: string }) => file.name === fileName);
}

async function handleRequest(
  request: Request,
  origin: string,
): Promise<Response> {
  const method = request.method;
  const path = pathForRequest(request);
  const url = new URL(request.url);

  if (!supabaseUrl || !supabaseKey) {
    return jsonResponse(503, {
      error: "Supabase Edge Function is missing its service configuration.",
    }, origin);
  }

  await ensureAdmin();

  if (method === "POST" && path === "/auth/register") {
    let body: Record<string, unknown>;
    try {
      body = await readJson(request);
    } catch {
      return jsonResponse(400, { error: "Некорректные данные" }, origin);
    }
    const login = String(body.login || "").trim().toLowerCase();
    const name = String(body.name || "").trim().slice(0, 24);
    const password = body.password;
    if (!/^[a-z0-9_-]{3,24}$/i.test(login)) {
      return jsonResponse(400, {
        error: "Логин: 3-24 символа, только буквы, цифры, _ или -",
      }, origin);
    }
    if (!name) return jsonResponse(400, { error: "Укажите имя" }, origin);
    if (typeof password !== "string" || password.length < 6) {
      return jsonResponse(400, {
        error: "Пароль должен содержать не менее 6 символов",
      }, origin);
    }
    const { data: exists, error: lookupError } = await supabase
      .from("users")
      .select("id")
      .eq("login", login)
      .maybeSingle();
    if (lookupError) throw lookupError;
    if (exists) {
      return jsonResponse(409, { error: "Такой логин уже занят" }, origin);
    }

    const credentials = await hashPassword(password);
    const user = {
      id: makeId("user"),
      login,
      name,
      avatar: "",
      role: "user",
      banned: false,
      salt: credentials.salt,
      password_hash: credentials.hash,
    };
    const { data: inserted, error } = await supabase
      .from("users")
      .insert(user)
      .select("*")
      .single();
    if (error) {
      if (error.code === "23505") {
        return jsonResponse(409, { error: "Такой логин уже занят" }, origin);
      }
      throw error;
    }
    const sessionToken = randomHex(32);
    const { error: sessionError } = await supabase.from("sessions").insert({
      token: await tokenHash(sessionToken),
      user_id: inserted.id,
    });
    if (sessionError) throw sessionError;
    return jsonResponse(201, { ...publicUser(inserted), sessionToken }, origin);
  }

  if (method === "POST" && path === "/auth/login") {
    const body = await readJson(request);
    const login = String(body.login || "").trim().toLowerCase();
    const { data: user, error } = await supabase
      .from("users")
      .select("*")
      .eq("login", login)
      .maybeSingle();
    if (error) throw error;
    if (
      !user || user.banned || typeof body.password !== "string" ||
      !await verifyPassword(body.password, user)
    ) {
      return jsonResponse(401, {
        error: user?.banned
          ? "Аккаунт заблокирован"
          : "Неверный логин или пароль",
      }, origin);
    }
    const sessionToken = randomHex(32);
    const { error: sessionError } = await supabase.from("sessions").insert({
      token: await tokenHash(sessionToken),
      user_id: user.id,
    });
    if (sessionError) throw sessionError;
    return jsonResponse(200, { ...publicUser(user), sessionToken }, origin);
  }

  if (method === "POST" && path === "/auth/logout") {
    const token = request.headers.get("authorization")?.match(
      /^Bearer\s+([a-f0-9]{64})$/i,
    )?.[1];
    if (token) {
      await supabase.from("sessions").delete().eq(
        "token",
        await tokenHash(token),
      );
    }
    return jsonResponse(200, { ok: true }, origin);
  }

  if (method === "GET" && path === "/auth/me") {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    return jsonResponse(200, publicUser(auth.user), origin);
  }

  if (method === "PATCH" && path === "/profile") {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    const body = await readJson(request);
    const name = String(body.name || "").trim().slice(0, 24);
    if (!name) {
      return jsonResponse(400, { error: "Укажите имя профиля" }, origin);
    }
    const update: Record<string, string> = { name };
    if (body.avatarPath !== undefined) {
      const avatarPath = String(body.avatarPath || "");
      if (
        !avatarPath.startsWith(`avatars/${auth.user.id}/`) ||
        !imageExtension(extensionOf(avatarPath)) ||
        !await mediaObjectExists(avatarPath)
      ) {
        return jsonResponse(
          400,
          { error: "Некорректный файл аватара" },
          origin,
        );
      }
      update.avatar = publicMediaUrl(avatarPath);
    }
    const { data: user, error } = await supabase
      .from("users")
      .update(update)
      .eq("id", auth.user.id)
      .select("*")
      .single();
    if (error) throw error;
    return jsonResponse(200, publicUser(user), origin);
  }

  if (method === "GET" && (path === "/users" || path === "/users/directory")) {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    const { data: users, error } = await supabase
      .from("users")
      .select("id,login,name,avatar,role,banned,created_at")
      .eq("banned", false)
      .limit(200);
    if (error) throw error;
    const query = String(url.searchParams.get("q") || "").trim()
      .toLocaleLowerCase();
    const visibleUsers = (users || [])
      .filter((user: PublicUserRecord) =>
        path === "/users/directory" || user.id !== auth.user.id
      )
      .filter((user: PublicUserRecord) => {
        if (!query) return true;
        const name = String(user.name || "").toLocaleLowerCase();
        const login = String(user.login || "").toLocaleLowerCase();
        return name.includes(query) || login.includes(query) ||
          `@${login}`.includes(query);
      })
      .sort((a: PublicUserRecord, b: PublicUserRecord) =>
        a.name.localeCompare(b.name, "ru")
      )
      .map(publicUser);
    return jsonResponse(200, visibleUsers, origin);
  }

  if (method === "GET" && path === "/messages") {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    const { data: rows, error } = await supabase
      .from("messages")
      .select("*")
      .or(`sender_id.eq.${auth.user.id},recipient_id.eq.${auth.user.id}`)
      .order("created_at", { ascending: false });
    if (error) throw error;
    const userIds = [
      ...new Set(
        (rows || [])
          .flatMap((
            message: Record<string, string>,
          ) => [message.sender_id, message.recipient_id])
          .filter((id: string) => id !== auth.user.id),
      ),
    ];
    const { data: users, error: usersError } = userIds.length
      ? await supabase.from("users").select("*").in("id", userIds)
      : { data: [], error: null };
    if (usersError) throw usersError;
    const userMap = new Map<string, UserRecord>(
      (users || []).map((user: UserRecord) => [user.id, user]),
    );
    const conversations = new Map<string, {
      user: ReturnType<typeof publicUser>;
      unreadCount: number;
      latestMessage: {
        id: string;
        text: string;
        senderId: string;
        createdAt: string;
      } | null;
    }>();
    for (const message of rows || []) {
      const otherId = message.sender_id === auth.user.id
        ? message.recipient_id
        : message.sender_id;
      const other = userMap.get(otherId);
      if (!other || other.banned) continue;
      let conversation = conversations.get(otherId);
      if (!conversation) {
        conversation = {
          user: publicUser(other),
          unreadCount: 0,
          latestMessage: null,
        };
      }
      if (message.recipient_id === auth.user.id && !message.read_at) {
        conversation.unreadCount += 1;
      }
      if (!conversation.latestMessage) {
        conversation.latestMessage = {
          id: message.id,
          text: message.text,
          senderId: message.sender_id,
          createdAt: message.created_at,
        };
      }
      conversations.set(otherId, conversation);
    }
    return jsonResponse(200, [...conversations.values()], origin);
  }

  if (method === "POST" && path === "/messages/read") {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    const body = await readJson(request);
    const ids = Array.isArray(body.userIds)
      ? body.userIds.filter((id): id is string => typeof id === "string").slice(
        0,
        1000,
      )
      : [];
    if (ids.length) {
      const { error } = await supabase.from("messages")
        .update({ read_at: new Date().toISOString() })
        .eq("recipient_id", auth.user.id)
        .in("sender_id", ids)
        .is("read_at", null);
      if (error) throw error;
    }
    return jsonResponse(200, { ok: true }, origin);
  }

  const directMatch = path.match(/^\/messages\/([a-zA-Z0-9_-]+)$/);
  if (directMatch && (method === "GET" || method === "POST")) {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    const { data: other, error: userError } = await supabase.from("users")
      .select("*")
      .eq("id", directMatch[1])
      .eq("banned", false)
      .maybeSingle();
    if (userError) throw userError;
    if (!other || other.id === auth.user.id) {
      return jsonResponse(404, { error: "Пользователь не найден" }, origin);
    }
    if (method === "GET") {
      const { data: messages, error } = await supabase.from("messages")
        .select("*")
        .or(
          `and(sender_id.eq.${auth.user.id},recipient_id.eq.${other.id}),and(sender_id.eq.${other.id},recipient_id.eq.${auth.user.id})`,
        )
        .order("created_at", { ascending: true });
      if (error) throw error;
      const { error: readError } = await supabase.from("messages")
        .update({ read_at: new Date().toISOString() })
        .eq("recipient_id", auth.user.id)
        .eq("sender_id", other.id)
        .is("read_at", null);
      if (readError) throw readError;
      return jsonResponse(
        200,
        (messages || []).map((message: Record<string, unknown>) => ({
          id: message.id,
          senderId: message.sender_id,
          sender: message.sender,
          recipientId: message.recipient_id,
          text: message.text,
          createdAt: message.created_at,
          readAt: message.read_at,
        })),
        origin,
      );
    }
    const body = await readJson(request);
    const text = String(body.text || "").trim();
    if (!text) {
      return jsonResponse(400, { error: "Введите текст сообщения" }, origin);
    }
    if (text.length > 2000) {
      return jsonResponse(400, {
        error: "Сообщение не должно превышать 2000 символов",
      }, origin);
    }
    const message = {
      id: makeId("message"),
      sender_id: auth.user.id,
      sender: auth.user.name,
      recipient_id: other.id,
      text,
    };
    const { error } = await supabase.from("messages").insert(message);
    if (error) throw error;
    return jsonResponse(201, {
      id: message.id,
      senderId: message.sender_id,
      sender: message.sender,
      recipientId: message.recipient_id,
      text: message.text,
      createdAt: new Date().toISOString(),
      readAt: null,
    }, origin);
  }

  if (path === "/messages/general" && (method === "GET" || method === "POST")) {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    if (method === "POST") {
      const body = await readJson(request);
      const text = String(body.text || "").trim();
      if (!text) {
        return jsonResponse(400, { error: "Введите текст сообщения" }, origin);
      }
      if (text.length > 2000) {
        return jsonResponse(400, {
          error: "Сообщение не должно превышать 2000 символов",
        }, origin);
      }
      const message = {
        id: makeId("general"),
        sender_id: auth.user.id,
        sender: auth.user.name,
        text,
      };
      const { error } = await supabase.from("general_messages").insert(message);
      if (error) throw error;
      return jsonResponse(201, {
        type: "chat",
        senderId: message.sender_id,
        sender: message.sender,
        text,
      }, origin);
    }
    const { data: messages, error } = await supabase.from("general_messages")
      .select("*")
      .order("created_at", { ascending: false })
      .limit(100);
    if (error) throw error;
    return jsonResponse(
      200,
      (messages || []).reverse().map((message: Record<string, unknown>) => ({
        id: message.id,
        type: "chat",
        senderId: message.sender_id,
        sender: message.sender,
        text: message.text,
        createdAt: message.created_at,
      })),
      origin,
    );
  }

  if (path === "/communities" && (method === "GET" || method === "POST")) {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    if (method === "GET") {
      const { data: rows, error } = await supabase.from("communities")
        .select("*")
        .order("created_at", { ascending: false });
      if (error) throw error;
      const communities = (rows || []).map(
        (community: Record<string, unknown>) => {
          const members = Array.isArray(community.members)
            ? community.members as string[]
            : [];
          return {
            id: community.id,
            name: community.name,
            description: community.description,
            owner: community.owner,
            members,
            memberCount: members.length,
            joined: members.includes(auth.user.id),
            isMember: members.includes(auth.user.id),
            createdAt: community.created_at,
            latestPost: Array.isArray(community.posts)
              ? community.posts[0] || null
              : null,
          };
        },
      );
      communities.sort((
        a: Record<string, unknown>,
        b: Record<string, unknown>,
      ) => Number(b.memberCount) - Number(a.memberCount));
      return jsonResponse(200, communities, origin);
    }
    const body = await readJson(request);
    const name = String(body.name || "").trim().slice(0, 40);
    const description = String(body.description || "").trim().slice(0, 500);
    if (name.length < 3) {
      return jsonResponse(400, {
        error: "Название должно содержать не менее 3 символов",
      }, origin);
    }
    if (!description) {
      return jsonResponse(
        400,
        { error: "Добавьте описание сообщества" },
        origin,
      );
    }
    const { data: existing, error: lookupError } = await supabase.from(
      "communities",
    )
      .select("id")
      .ilike("name", name)
      .maybeSingle();
    if (lookupError) throw lookupError;
    if (existing) {
      return jsonResponse(409, {
        error: "Сообщество с таким названием уже существует",
      }, origin);
    }
    const community = {
      id: makeId("community"),
      name,
      description,
      owner: { id: auth.user.id, name: auth.user.name },
      members: [auth.user.id],
      posts: [],
    };
    const { error } = await supabase.from("communities").insert(community);
    if (error) throw error;
    return jsonResponse(201, {
      ...community,
      memberCount: 1,
      joined: true,
      isMember: true,
      createdAt: new Date().toISOString(),
    }, origin);
  }

  const joinMatch = path.match(/^\/communities\/([a-zA-Z0-9-]+)\/join$/);
  if (joinMatch && (method === "POST" || method === "DELETE")) {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    const { data: community, error } = await supabase.from("communities")
      .select("*")
      .eq("id", joinMatch[1])
      .maybeSingle();
    if (error) throw error;
    if (!community) {
      return jsonResponse(404, { error: "Сообщество не найдено" }, origin);
    }
    const oldMembers = Array.isArray(community.members)
      ? community.members as string[]
      : [];
    const members = method === "POST"
      ? [...new Set([...oldMembers, auth.user.id])]
      : oldMembers.filter((id) => id !== auth.user.id);
    const { error: updateError } = await supabase.from("communities")
      .update({ members })
      .eq("id", community.id);
    if (updateError) throw updateError;
    return jsonResponse(200, {
      id: community.id,
      name: community.name,
      description: community.description,
      owner: community.owner,
      members,
      memberCount: members.length,
      joined: members.includes(auth.user.id),
      isMember: members.includes(auth.user.id),
      createdAt: community.created_at,
      posts: community.posts || [],
    }, origin);
  }

  const postMatch = path.match(/^\/communities\/([a-zA-Z0-9-]+)\/posts$/);
  if (postMatch && method === "POST") {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    const body = await readJson(request);
    const text = String(body.text || "").trim();
    if (!text) {
      return jsonResponse(400, { error: "Введите текст публикации" }, origin);
    }
    if (text.length > 1000) {
      return jsonResponse(400, {
        error: "Публикация не должна превышать 1000 символов",
      }, origin);
    }
    const { data: community, error } = await supabase.from("communities")
      .select("*")
      .eq("id", postMatch[1])
      .maybeSingle();
    if (error) throw error;
    if (!community) {
      return jsonResponse(404, { error: "Сообщество не найдено" }, origin);
    }
    const members = Array.isArray(community.members)
      ? community.members as string[]
      : [];
    if (!members.includes(auth.user.id)) {
      return jsonResponse(403, {
        error: "Подпишитесь на сообщество, чтобы публиковать записи",
      }, origin);
    }
    const post = {
      id: makeId("post"),
      authorId: auth.user.id,
      author: auth.user.name,
      text,
      createdAt: new Date().toISOString(),
    };
    const posts = [
      post,
      ...(Array.isArray(community.posts) ? community.posts : []),
    ].slice(0, 200);
    const { error: updateError } = await supabase.from("communities")
      .update({ posts })
      .eq("id", community.id);
    if (updateError) throw updateError;
    return jsonResponse(201, post, origin);
  }

  const communityMatch = path.match(/^\/communities\/([a-zA-Z0-9-]+)$/);
  if (communityMatch && method === "GET") {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    const { data: community, error } = await supabase.from("communities")
      .select("*")
      .eq("id", communityMatch[1])
      .maybeSingle();
    if (error) throw error;
    if (!community) {
      return jsonResponse(404, { error: "Сообщество не найдено" }, origin);
    }
    const members = Array.isArray(community.members)
      ? community.members as string[]
      : [];
    return jsonResponse(200, {
      id: community.id,
      name: community.name,
      description: community.description,
      owner: community.owner,
      members,
      memberCount: members.length,
      joined: members.includes(auth.user.id),
      isMember: members.includes(auth.user.id),
      createdAt: community.created_at,
      posts: community.posts || [],
    }, origin);
  }

  if (path === "/media/upload-url" && method === "POST") {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    return createMediaUpload(request, auth.user, origin);
  }

  if (path === "/stories" && (method === "GET" || method === "POST")) {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    if (method === "GET") {
      const { error: deleteError } = await supabase.from("stories")
        .delete()
        .lt("expires_at", new Date().toISOString());
      if (deleteError) throw deleteError;
      const { data: stories, error } = await supabase.from("stories")
        .select("*")
        .order("created_at", { ascending: false });
      if (error) throw error;
      return jsonResponse(
        200,
        (stories || []).map((story: Record<string, unknown>) => ({
          id: story.id,
          authorId: story.author_id,
          author: story.author,
          avatar: story.avatar || "",
          src: story.src,
          mediaType: story.media_type,
          caption: story.caption || "",
          createdAt: story.created_at,
          expiresAt: story.expires_at,
        })),
        origin,
      );
    }
    const body = await readJson(request);
    const path = String(body.path || "");
    if (
      !path.startsWith(`stories/${auth.user.id}/`) ||
      !await mediaObjectExists(path)
    ) {
      return jsonResponse(400, { error: "Файл истории не найден" }, origin);
    }
    const extension = extensionOf(path);
    const isImage = imageExtension(extension);
    const isVideo = videoExtension(extension);
    if (!isImage && !isVideo) {
      return jsonResponse(
        400,
        { error: "Неподдерживаемый тип файла истории" },
        origin,
      );
    }
    const now = new Date();
    const story = {
      id: makeId("story"),
      author_id: auth.user.id,
      author: auth.user.name,
      avatar: auth.user.avatar || "",
      src: publicMediaUrl(path),
      media_type: isImage ? "image" : "video",
      caption: String(body.caption || "").trim().slice(0, 120),
      created_at: now.toISOString(),
      expires_at: new Date(now.getTime() + 24 * 60 * 60 * 1000).toISOString(),
    };
    const { error } = await supabase.from("stories").insert(story);
    if (error) throw error;
    return jsonResponse(201, {
      id: story.id,
      authorId: story.author_id,
      author: story.author,
      avatar: story.avatar,
      src: story.src,
      mediaType: story.media_type,
      caption: story.caption,
      createdAt: story.created_at,
      expiresAt: story.expires_at,
    }, origin);
  }

  if (path === "/reels" && (method === "GET" || method === "POST")) {
    if (method === "GET") {
      const { data: reels, error } = await supabase.from("reels")
        .select("*")
        .order("created_at", { ascending: false });
      if (error) throw error;
      return jsonResponse(
        200,
        (reels || []).map((reel: Record<string, unknown>) => ({
          id: reel.id,
          src: reel.src,
          title: reel.title,
          author: reel.author,
          createdAt: reel.created_at,
        })),
        origin,
      );
    }
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    const body = await readJson(request);
    const path = String(body.path || "");
    if (
      !path.startsWith(`reels/${auth.user.id}/`) ||
      !await mediaObjectExists(path)
    ) {
      return jsonResponse(400, { error: "Видео не найдено" }, origin);
    }
    if (!videoExtension(extensionOf(path))) {
      return jsonResponse(400, {
        error: "Для рилса нужно видео MP4, WebM, MOV или M4V",
      }, origin);
    }
    const reel = {
      id: makeId("reel"),
      src: publicMediaUrl(path),
      title: String(body.title || "Новое видео").trim().slice(0, 80) ||
        "Новое видео",
      author: auth.user.name,
      created_at: new Date().toISOString(),
    };
    const { error } = await supabase.from("reels").insert(reel);
    if (error) throw error;
    return jsonResponse(201, {
      id: reel.id,
      src: reel.src,
      title: reel.title,
      author: reel.author,
      createdAt: reel.created_at,
    }, origin);
  }

  if (path === "/admin/users" && method === "GET") {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    if (auth.user.role !== "admin") {
      return jsonResponse(403, { error: "Недостаточно прав" }, origin);
    }
    const { data: users, error } = await supabase.from("users")
      .select("id,login,name,avatar,role,banned,created_at");
    if (error) throw error;
    return jsonResponse(
      200,
      (users || []).map((user: PublicUserRecord) => publicUser(user)),
      origin,
    );
  }

  const adminMatch = path.match(/^\/admin\/users\/([a-zA-Z0-9_-]+)$/);
  if (adminMatch && (method === "PATCH" || method === "DELETE")) {
    const auth = await requireUser(request, origin);
    if ("response" in auth) return auth.response;
    if (auth.user.role !== "admin") {
      return jsonResponse(403, { error: "Недостаточно прав" }, origin);
    }
    if (adminMatch[1] === auth.user.id) {
      return jsonResponse(400, {
        error: "Нельзя изменить или удалить свой админ-аккаунт",
      }, origin);
    }
    if (method === "DELETE") {
      const { error: sessionsError } = await supabase.from("sessions").delete()
        .eq("user_id", adminMatch[1]);
      if (sessionsError) throw sessionsError;
      const { error } = await supabase.from("users").delete().eq(
        "id",
        adminMatch[1],
      );
      if (error) throw error;
      return jsonResponse(200, { ok: true }, origin);
    }
    const body = await readJson(request);
    const update: Record<string, unknown> = {};
    if (typeof body.name === "string" && body.name.trim()) {
      update.name = body.name.trim().slice(0, 24);
    }
    if (
      typeof body.role === "string" && ["user", "admin"].includes(body.role)
    ) {
      update.role = body.role;
    }
    if (typeof body.banned === "boolean") update.banned = body.banned;
    const { data: user, error } = await supabase.from("users")
      .update(update)
      .eq("id", adminMatch[1])
      .select("*")
      .single();
    if (error) throw error;
    return jsonResponse(200, publicUser(user), origin);
  }

  return jsonResponse(404, { error: "Маршрут не найден" }, origin);
}

Deno.serve(async (request: Request) => {
  const origin = request.headers.get("origin") || "";
  if (!isAllowedOrigin(origin)) {
    return jsonResponse(
      403,
      { error: "Запрос с этого сайта запрещён" },
      origin,
    );
  }
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders(origin) });
  }
  try {
    return await handleRequest(request, origin);
  } catch (error) {
    console.error("Supabase API request failed:", {
      path: pathForRequest(request),
      message: error instanceof Error ? error.message : String(error),
    });
    return jsonResponse(500, { error: "Внутренняя ошибка сервера" }, origin);
  }
});
