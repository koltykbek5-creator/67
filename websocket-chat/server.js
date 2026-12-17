const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer, OPEN } = require('ws');

const uploadsDir = path.join(__dirname, 'assets', 'uploads');
const dataDir = path.join(__dirname, 'data');
const reelsFile = path.join(dataDir, 'reels.json');
const usersFile = path.join(dataDir, 'users.json');
const communitiesFile = path.join(dataDir, 'communities.json');
const messagesFile = path.join(dataDir, 'messages.json');
const storiesFile = path.join(dataDir, 'stories.json');
fs.mkdirSync(uploadsDir, { recursive: true });
fs.mkdirSync(dataDir, { recursive: true });
if (!fs.existsSync(reelsFile)) fs.writeFileSync(reelsFile, '[]');
if (!fs.existsSync(usersFile)) fs.writeFileSync(usersFile, '[]');
if (!fs.existsSync(communitiesFile)) fs.writeFileSync(communitiesFile, '[]');
if (!fs.existsSync(messagesFile)) fs.writeFileSync(messagesFile, '[]');
if (!fs.existsSync(storiesFile)) fs.writeFileSync(storiesFile, '[]');

const sessions = new Map();

function readUsers() {
    try {
        return JSON.parse(fs.readFileSync(usersFile, 'utf8'));
    } catch (_error) {
        return [];
    }
}

function saveUsers(users) {
    fs.writeFileSync(usersFile, JSON.stringify(users, null, 2));
}

function readMessages() {
    const messages = JSON.parse(fs.readFileSync(messagesFile, 'utf8'));
    if (!Array.isArray(messages)) throw new Error('INVALID_MESSAGES_DATA');
    return messages;
}

function saveMessages(messages) {
    fs.writeFileSync(messagesFile, JSON.stringify(messages, null, 2));
}

function readStories() {
    const stories = JSON.parse(fs.readFileSync(storiesFile, 'utf8'));
    if (!Array.isArray(stories)) throw new Error('INVALID_STORIES_DATA');
    const activeStories = stories.filter((story) => new Date(story.expiresAt).getTime() > Date.now());
    if (activeStories.length !== stories.length) saveStories(activeStories);
    return activeStories;
}

function saveStories(stories) {
    fs.writeFileSync(storiesFile, JSON.stringify(stories, null, 2));
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
    const hash = crypto.pbkdf2Sync(password, salt, 120000, 64, 'sha512').toString('hex');
    return { salt, hash };
}

function verifyPassword(password, user) {
    return crypto.timingSafeEqual(
        Buffer.from(hashPassword(password, user.salt).hash, 'hex'),
        Buffer.from(user.passwordHash, 'hex')
    );
}

function ensureDefaultAdmin() {
    const users = readUsers();
    if (!users.some((user) => user.role === 'admin')) {
        const credentials = hashPassword(process.env.ADMIN_PASSWORD || 'admin123');
        users.push({
            id: `admin-${Date.now()}`,
            login: (process.env.ADMIN_LOGIN || 'admin').trim().toLowerCase(),
            name: 'Администратор',
            role: 'admin',
            banned: false,
            salt: credentials.salt,
            passwordHash: credentials.hash,
            createdAt: new Date().toISOString()
        });
        saveUsers(users);
    }
}

ensureDefaultAdmin();

function parseCookies(req) {
    const cookies = {};
    for (const item of (req.headers.cookie || '').split(';')) {
        const separator = item.indexOf('=');
        if (separator > 0) cookies[item.slice(0, separator).trim()] = decodeURIComponent(item.slice(separator + 1).trim());
    }
    return cookies;
}

function sendAuthenticatedUser(res, user, status = 200) {
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { userId: user.id });
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Set-Cookie': `session=${token}; HttpOnly; Path=/; SameSite=Strict`
    });
    res.end(JSON.stringify(publicUser(user)));
}

function getSession(req) {
    const token = parseCookies(req).session;
    return token ? sessions.get(token) : null;
}

function requireAuth(req, res) {
    const session = getSession(req);
    if (!session) {
        sendJson(res, 401, { error: 'Требуется вход' });
        return null;
    }
    const user = readUsers().find((item) => item.id === session.userId);
    if (!user || user.banned) {
        sendJson(res, 403, { error: 'Аккаунт заблокирован или удалён' });
        return null;
    }
    return user;
}

function requireAdmin(req, res) {
    const user = requireAuth(req, res);
    if (user && user.role !== 'admin') {
        sendJson(res, 403, { error: 'Недостаточно прав' });
        return null;
    }
    return user;
}

function readJsonBody(req, callback, maxBytes = 100 * 1024) {
    readRequest(req, maxBytes, (error, body) => {
        if (error) return callback(error);
        try {
            callback(null, body.length ? JSON.parse(body.toString('utf8')) : {});
        } catch (_error) {
            callback(new Error('INVALID_JSON'));
        }
    });
}

const mimeTypes = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.png': 'image/png',
    '.webp': 'image/webp',
    '.gif': 'image/gif',
    '.mp3': 'audio/mpeg',
    '.mp4': 'video/mp4',
    '.webm': 'video/webm',
    '.mov': 'video/quicktime',
    '.m4v': 'video/mp4'
};

function sendJson(res, status, value) {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(value));
}

function readRequest(req, maxBytes, callback) {
    const chunks = [];
    let size = 0;
    let finished = false;
    req.on('data', (chunk) => {
        size += chunk.length;
        if (size > maxBytes) {
            if (finished) return;
            finished = true;
            callback(new Error('VIDEO_TOO_LARGE'));
            return;
        }
        if (finished) return;
        chunks.push(chunk);
    });
    req.on('end', () => {
        if (!finished) {
            finished = true;
            callback(null, Buffer.concat(chunks));
        }
    });
    req.on('error', (error) => {
        if (!finished) {
            finished = true;
            callback(error);
        }
    });
}

function parseMultipart(body, contentType) {
    const boundaryMatch = contentType.match(/boundary=(?:"([^"]+)"|([^;]+))/i);
    if (!boundaryMatch) throw new Error('INVALID_MULTIPART');

    const boundary = Buffer.from(`--${boundaryMatch[1] || boundaryMatch[2]}`);
    const fields = {};
    const files = [];
    let start = 0;

    while (true) {
        const partStart = body.indexOf(boundary, start);
        if (partStart === -1) break;
        let contentStart = body.indexOf(Buffer.from('\r\n\r\n'), partStart);
        if (contentStart === -1) break;
        contentStart += 4;
        const nextBoundary = body.indexOf(boundary, contentStart);
        if (nextBoundary === -1) break;

        const headerBuffer = body.slice(partStart + boundary.length, contentStart - 4);
        const content = body.slice(contentStart, nextBoundary - 2);
        const headers = headerBuffer.toString('utf8');
        const nameMatch = headers.match(/name="([^"]+)"/i);
        const filenameMatch = headers.match(/filename="([^"]*)"/i);

        if (nameMatch) {
            const name = nameMatch[1];
            if (filenameMatch && filenameMatch[1]) {
                files.push({
                    field: name,
                    name: path.basename(filenameMatch[1]),
                    buffer: content
                });
            } else {
                fields[name] = content.toString('utf8');
            }
        }
        start = nextBoundary;
    }

    return { fields, files };
}

function publicUser(user) {
    return {
        id: user.id,
        login: user.login,
        name: user.name,
        role: user.role,
        avatar: user.avatar || ''
    };
}

function readCommunities() {
    return JSON.parse(fs.readFileSync(communitiesFile, 'utf8'));
}

function saveCommunities(communities) {
    fs.writeFileSync(communitiesFile, JSON.stringify(communities, null, 2));
}

function publicCommunity(community, user, includePosts = false) {
    const members = Array.isArray(community.members) ? community.members : [];
    const posts = Array.isArray(community.posts) ? community.posts : [];
    const result = {
        id: community.id,
        name: community.name,
        description: community.description,
        owner: community.owner,
        createdAt: community.createdAt,
        memberCount: members.length,
        isMember: members.includes(user.id),
        latestPost: posts[0] || null
    };
    if (includePosts) result.posts = posts;
    return result;
}

const server = http.createServer((req, res) => {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);

    if (req.method === 'POST' && url.pathname === '/api/auth/register') {
        return readJsonBody(req, (error, body) => {
            if (error) return sendJson(res, 400, { error: 'Некорректные данные' });
            const login = String(body.login || '').trim().toLowerCase();
            const name = String(body.name || '').trim().slice(0, 24);
            if (!/^[a-z0-9_-]{3,24}$/i.test(login)) {
                return sendJson(res, 400, { error: 'Логин: 3-24 символа, только буквы, цифры, _ или -' });
            }
            if (!name) return sendJson(res, 400, { error: 'Укажите имя' });
            if (typeof body.password !== 'string' || body.password.length < 6) {
                return sendJson(res, 400, { error: 'Пароль должен содержать не менее 6 символов' });
            }
            const users = readUsers();
            if (users.some((user) => user.login === login)) {
                return sendJson(res, 409, { error: 'Такой логин уже занят' });
            }
            const credentials = hashPassword(body.password);
            const user = {
                id: `user-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
                login,
                name,
                avatar: '',
                role: 'user',
                banned: false,
                salt: credentials.salt,
                passwordHash: credentials.hash,
                createdAt: new Date().toISOString()
            };
            users.push(user);
            saveUsers(users);
            sendAuthenticatedUser(res, user, 201);
        });
    }

    if (req.method === 'POST' && url.pathname === '/api/auth/login') {
        return readJsonBody(req, (error, body) => {
            if (error) return sendJson(res, 400, { error: 'Некорректные данные' });
            const login = String(body.login || '').trim().toLowerCase();
            const user = readUsers().find((item) => item.login === login);
            if (!user || user.banned || typeof body.password !== 'string' || !verifyPassword(body.password, user)) {
                return sendJson(res, 401, { error: user && user.banned ? 'Аккаунт заблокирован' : 'Неверный логин или пароль' });
            }
            sendAuthenticatedUser(res, user);
        });
    }

    if (req.method === 'GET' && url.pathname === '/api/auth/me') {
        const user = requireAuth(req, res);
        if (!user) return;
        return sendJson(res, 200, publicUser(user));
    }

    if (req.method === 'PATCH' && url.pathname === '/api/profile') {
        const profileUser = requireAuth(req, res);
        if (!profileUser) return;
        if (!(req.headers['content-type'] || '').toLowerCase().startsWith('multipart/form-data')) {
            return sendJson(res, 400, { error: 'Неверный формат запроса' });
        }

        return readRequest(req, 6 * 1024 * 1024, (error, body) => {
            if (error) return sendJson(res, 413, { error: 'Аватар должен быть не больше 5 МБ' });
            try {
                const { fields, files } = parseMultipart(body, req.headers['content-type']);
                const name = String(fields.name || '').trim().slice(0, 24);
                if (!name) return sendJson(res, 400, { error: 'Укажите имя профиля' });

                const avatar = files.find((file) => file.field === 'avatar');
                let avatarPath = profileUser.avatar || '';
                if (avatar) {
                    if (!avatar.buffer.length) {
                        return sendJson(res, 400, { error: 'Выбран пустой файл аватара' });
                    }
                    if (avatar.buffer.length > 5 * 1024 * 1024) {
                        return sendJson(res, 413, { error: 'Аватар должен быть не больше 5 МБ' });
                    }
                    const extension = path.extname(avatar.name).toLowerCase();
                    if (!['.jpg', '.jpeg', '.png', '.webp', '.gif'].includes(extension)) {
                        return sendJson(res, 400, { error: 'Поддерживаются JPG, PNG, WebP и GIF' });
                    }
                    const safeName = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${extension}`;
                    fs.writeFileSync(path.join(uploadsDir, safeName), avatar.buffer);
                    avatarPath = `/assets/uploads/${encodeURIComponent(safeName)}`;
                }

                const users = readUsers();
                const user = users.find((item) => item.id === profileUser.id);
                if (!user) return sendJson(res, 404, { error: 'Пользователь не найден' });
                user.name = name;
                user.avatar = avatarPath;
                saveUsers(users);

                wss.clients.forEach((client) => {
                    if (client.user && client.user.id === user.id) client.user = user;
                });
                return sendJson(res, 200, publicUser(user));
            } catch (_error) {
                return sendJson(res, 400, { error: 'Не удалось сохранить профиль' });
            }
        });
    }

    if (req.method === 'GET' && url.pathname === '/api/users') {
        const user = requireAuth(req, res);
        if (!user) return;
        return sendJson(res, 200, readUsers()
            .filter((item) => item.id !== user.id && !item.banned)
            .map(publicUser));
    }

    if (req.method === 'GET' && url.pathname === '/api/users/directory') {
        const user = requireAuth(req, res);
        if (!user) return;
        const query = String(url.searchParams.get('q') || '').trim().toLocaleLowerCase();
        const users = readUsers()
            .filter((item) => !item.banned)
            .filter((item) => {
                if (!query) return true;
                const name = String(item.name || '').toLocaleLowerCase();
                const login = String(item.login || '').toLocaleLowerCase();
                return name.includes(query) || login.includes(query) || `@${login}`.includes(query);
            })
            .sort((a, b) => String(a.name || '').localeCompare(String(b.name || ''), 'ru'))
            .slice(0, 200)
            .map(publicUser);
        return sendJson(res, 200, users);
    }

    if (req.method === 'GET' && url.pathname === '/api/messages') {
        const user = requireAuth(req, res);
        if (!user) return;
        try {
            const users = new Map(readUsers().map((item) => [item.id, item]));
            const conversations = new Map();
            readMessages().forEach((message) => {
                if (message.senderId !== user.id && message.recipientId !== user.id) return;
                const otherId = message.senderId === user.id ? message.recipientId : message.senderId;
                const otherUser = users.get(otherId);
                if (!otherUser || otherUser.banned) return;
                let conversation = conversations.get(otherId);
                if (!conversation) {
                    conversation = {
                        user: publicUser(otherUser),
                        unreadCount: 0,
                        latestMessage: null
                    };
                    conversations.set(otherId, conversation);
                }
                if (message.recipientId === user.id && !message.readAt) conversation.unreadCount += 1;
                if (!conversation.latestMessage
                    || message.createdAt > conversation.latestMessage.createdAt) {
                    conversation.latestMessage = {
                        text: message.text,
                        senderId: message.senderId,
                        createdAt: message.createdAt
                    };
                }
            });
            return sendJson(res, 200, [...conversations.values()]
                .sort((left, right) => right.latestMessage.createdAt.localeCompare(left.latestMessage.createdAt)));
        } catch (_error) {
            return sendJson(res, 500, { error: 'Не удалось загрузить личные чаты' });
        }
    }

    if (req.method === 'POST' && url.pathname === '/api/messages/read') {
        const user = requireAuth(req, res);
        if (!user) return;
        return readJsonBody(req, (error, body) => {
            if (error) return sendJson(res, 400, { error: 'Некорректные данные' });
            if (!Array.isArray(body.userIds) || body.userIds.length > 1000) {
                return sendJson(res, 400, { error: 'Некорректный список переписок' });
            }
            try {
                const userIds = new Set(body.userIds.filter((id) => typeof id === 'string'));
                const messages = readMessages();
                const readAt = new Date().toISOString();
                let changed = false;
                messages.forEach((message) => {
                    if (message.recipientId === user.id && userIds.has(message.senderId) && !message.readAt) {
                        message.readAt = readAt;
                        changed = true;
                    }
                });
                if (changed) saveMessages(messages);
                return sendJson(res, 200, { ok: true });
            } catch (_error) {
                return sendJson(res, 500, { error: 'Не удалось отметить сообщения прочитанными' });
            }
        });
    }

    const directMessagesMatch = url.pathname.match(/^\/api\/messages\/([a-zA-Z0-9_-]+)$/);
    if (directMessagesMatch && (req.method === 'GET' || req.method === 'POST')) {
        const user = requireAuth(req, res);
        if (!user) return;
        const otherUser = readUsers().find((item) => item.id === directMessagesMatch[1] && !item.banned);
        if (!otherUser || otherUser.id === user.id) {
            return sendJson(res, 404, { error: 'Пользователь не найден' });
        }

        if (req.method === 'GET') {
            try {
                const messages = readMessages();
                const conversation = messages.filter((message) =>
                    (message.senderId === user.id && message.recipientId === otherUser.id)
                    || (message.senderId === otherUser.id && message.recipientId === user.id)
                );
                const readAt = new Date().toISOString();
                let changed = false;
                conversation.forEach((message) => {
                    if (message.recipientId === user.id && !message.readAt) {
                        message.readAt = readAt;
                        changed = true;
                    }
                });
                if (changed) saveMessages(messages);
                return sendJson(res, 200, conversation);
            } catch (_error) {
                return sendJson(res, 500, { error: 'Не удалось загрузить переписку' });
            }
        }

        return readJsonBody(req, (error, body) => {
            if (error) return sendJson(res, 400, { error: 'Некорректные данные' });
            const text = String(body.text || '').trim();
            if (!text) return sendJson(res, 400, { error: 'Введите текст сообщения' });
            if (text.length > 2000) return sendJson(res, 400, { error: 'Сообщение не должно превышать 2000 символов' });

            try {
                const messages = readMessages();
                const message = {
                    id: `message-${Date.now()}-${crypto.randomBytes(6).toString('hex')}`,
                    senderId: user.id,
                    sender: user.name,
                    recipientId: otherUser.id,
                    text,
                    createdAt: new Date().toISOString(),
                    readAt: null
                };
                messages.push(message);
                saveMessages(messages);

                const packet = JSON.stringify({ type: 'direct-message', message });
                wss.clients.forEach((client) => {
                    if (client.readyState === OPEN && client.user && client.user.id === otherUser.id) {
                        client.send(packet);
                    }
                });
                return sendJson(res, 201, message);
            } catch (_error) {
                return sendJson(res, 500, { error: 'Не удалось сохранить личное сообщение' });
            }
        });
    }

    if (req.method === 'POST' && url.pathname === '/api/auth/logout') {
        const token = parseCookies(req).session;
        if (token) sessions.delete(token);
        res.writeHead(200, {
            'Content-Type': 'application/json; charset=utf-8',
            'Set-Cookie': 'session=; HttpOnly; Path=/; Max-Age=0; SameSite=Strict'
        });
        return res.end(JSON.stringify({ ok: true }));
    }

    if (url.pathname === '/api/communities' && (req.method === 'GET' || req.method === 'POST')) {
        const user = requireAuth(req, res);
        if (!user) return;

        if (req.method === 'GET') {
            try {
                const communities = readCommunities()
                    .map((community) => publicCommunity(community, user))
                    .sort((left, right) => right.memberCount - left.memberCount || right.createdAt.localeCompare(left.createdAt));
                return sendJson(res, 200, communities);
            } catch (_error) {
                return sendJson(res, 500, { error: 'Не удалось загрузить сообщества' });
            }
        }

        return readJsonBody(req, (error, body) => {
            if (error) return sendJson(res, 400, { error: 'Некорректные данные' });
            const name = String(body.name || '').trim().slice(0, 40);
            const description = String(body.description || '').trim().slice(0, 500);
            if (name.length < 3) return sendJson(res, 400, { error: 'Название должно содержать не менее 3 символов' });
            if (!description) return sendJson(res, 400, { error: 'Добавьте описание сообщества' });

            try {
                const communities = readCommunities();
                if (communities.some((community) => community.name.toLocaleLowerCase() === name.toLocaleLowerCase())) {
                    return sendJson(res, 409, { error: 'Сообщество с таким названием уже существует' });
                }
                const community = {
                    id: `community-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`,
                    name,
                    description,
                    owner: { id: user.id, name: user.name },
                    members: [user.id],
                    posts: [],
                    createdAt: new Date().toISOString()
                };
                communities.unshift(community);
                saveCommunities(communities);
                return sendJson(res, 201, publicCommunity(community, user, true));
            } catch (_error) {
                return sendJson(res, 500, { error: 'Не удалось создать сообщество' });
            }
        });
    }

    const joinMatch = url.pathname.match(/^\/api\/communities\/([a-zA-Z0-9-]+)\/join$/);
    if (joinMatch && (req.method === 'POST' || req.method === 'DELETE')) {
        const user = requireAuth(req, res);
        if (!user) return;
        try {
            const communities = readCommunities();
            const community = communities.find((item) => item.id === joinMatch[1]);
            if (!community) return sendJson(res, 404, { error: 'Сообщество не найдено' });
            if (!Array.isArray(community.members)) community.members = [];
            if (req.method === 'POST' && !community.members.includes(user.id)) community.members.push(user.id);
            if (req.method === 'DELETE') {
                community.members = community.members.filter((memberId) => memberId !== user.id);
            }
            saveCommunities(communities);
            return sendJson(res, 200, publicCommunity(community, user, true));
        } catch (_error) {
            return sendJson(res, 500, { error: 'Не удалось изменить подписку' });
        }
    }

    const postsMatch = url.pathname.match(/^\/api\/communities\/([a-zA-Z0-9-]+)\/posts$/);
    if (postsMatch && req.method === 'POST') {
        const user = requireAuth(req, res);
        if (!user) return;
        return readJsonBody(req, (error, body) => {
            if (error) return sendJson(res, 400, { error: 'Некорректные данные' });
            const text = String(body.text || '').trim();
            if (!text) return sendJson(res, 400, { error: 'Введите текст публикации' });
            if (text.length > 1000) return sendJson(res, 400, { error: 'Публикация не должна превышать 1000 символов' });

            try {
                const communities = readCommunities();
                const community = communities.find((item) => item.id === postsMatch[1]);
                if (!community) return sendJson(res, 404, { error: 'Сообщество не найдено' });
                if (!Array.isArray(community.members) || !community.members.includes(user.id)) {
                    return sendJson(res, 403, { error: 'Подпишитесь на сообщество, чтобы публиковать записи' });
                }
                if (!Array.isArray(community.posts)) community.posts = [];
                const post = {
                    id: `post-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`,
                    authorId: user.id,
                    author: user.name,
                    text,
                    createdAt: new Date().toISOString()
                };
                community.posts.unshift(post);
                community.posts = community.posts.slice(0, 200);
                saveCommunities(communities);
                const notificationPacket = JSON.stringify({
                    type: 'community-post',
                    communityId: community.id,
                    communityName: community.name,
                    post
                });
                wss.clients.forEach((client) => {
                    if (client.readyState === OPEN
                        && client.user
                        && client.user.id !== user.id
                        && community.members.includes(client.user.id)) {
                        client.send(notificationPacket);
                    }
                });
                return sendJson(res, 201, post);
            } catch (_error) {
                return sendJson(res, 500, { error: 'Не удалось сохранить публикацию' });
            }
        });
    }

    const communityMatch = url.pathname.match(/^\/api\/communities\/([a-zA-Z0-9-]+)$/);
    if (communityMatch && req.method === 'GET') {
        const user = requireAuth(req, res);
        if (!user) return;
        try {
            const community = readCommunities().find((item) => item.id === communityMatch[1]);
            if (!community) return sendJson(res, 404, { error: 'Сообщество не найдено' });
            return sendJson(res, 200, publicCommunity(community, user, true));
        } catch (_error) {
            return sendJson(res, 500, { error: 'Не удалось загрузить сообщество' });
        }
    }

    if (req.method === 'GET' && url.pathname === '/api/admin/users') {
        const admin = requireAdmin(req, res);
        if (!admin) return;
        const users = readUsers().map(({ passwordHash, salt, ...user }) => user);
        return sendJson(res, 200, users);
    }

    if ((req.method === 'PATCH' || req.method === 'DELETE') && url.pathname.startsWith('/api/admin/users/')) {
        const admin = requireAdmin(req, res);
        if (!admin) return;
        const id = decodeURIComponent(url.pathname.slice('/api/admin/users/'.length));
        if (id === admin.id) return sendJson(res, 400, { error: 'Нельзя изменить или удалить свой админ-аккаунт' });
        const users = readUsers();
        const index = users.findIndex((user) => user.id === id);
        if (index === -1) return sendJson(res, 404, { error: 'Пользователь не найден' });

        if (req.method === 'DELETE') {
            users.splice(index, 1);
            saveUsers(users);
            for (const [token, session] of sessions) {
                if (session.userId === id) sessions.delete(token);
            }
            return sendJson(res, 200, { ok: true });
        }

        return readJsonBody(req, (error, body) => {
            if (error) return sendJson(res, 400, { error: 'Некорректные данные' });
            if (typeof body.name === 'string' && body.name.trim()) users[index].name = body.name.trim().slice(0, 24);
            if (typeof body.role === 'string' && ['user', 'admin'].includes(body.role)) users[index].role = body.role;
            if (typeof body.banned === 'boolean') users[index].banned = body.banned;
            saveUsers(users);
            const { passwordHash, salt, ...user } = users[index];
            sendJson(res, 200, user);
        });
    }

    if (req.method === 'GET' && url.pathname === '/api/stories') {
        const user = requireAuth(req, res);
        if (!user) return;
        try {
            return sendJson(res, 200, readStories());
        } catch (_error) {
            return sendJson(res, 500, { error: 'Не удалось загрузить истории' });
        }
    }

    if (req.method === 'POST' && url.pathname === '/api/stories') {
        const storyAuthor = requireAuth(req, res);
        if (!storyAuthor) return;
        const contentType = req.headers['content-type'] || '';
        if (!contentType.toLowerCase().startsWith('multipart/form-data')) {
            return sendJson(res, 400, { error: 'Неверный формат запроса' });
        }

        return readRequest(req, 101 * 1024 * 1024, (error, body) => {
            if (error) return sendJson(res, 413, { error: 'Файл истории слишком большой (максимум 100 МБ)' });
            try {
                const { fields, files } = parseMultipart(body, contentType);
                const media = files.find((file) => file.field === 'media');
                if (!media) return sendJson(res, 400, { error: 'Выберите фото или видео для истории' });
                if (!media.buffer.length) return sendJson(res, 400, { error: 'Выбран пустой файл' });

                const extension = path.extname(media.name).toLowerCase();
                const imageExtensions = ['.jpg', '.jpeg', '.png', '.webp', '.gif'];
                const videoExtensions = ['.mp4', '.webm', '.mov', '.m4v'];
                const isImage = imageExtensions.includes(extension);
                const isVideo = videoExtensions.includes(extension);
                if (!isImage && !isVideo) {
                    return sendJson(res, 400, { error: 'Поддерживаются JPG, PNG, WebP, GIF, MP4, WebM, MOV и M4V' });
                }
                const maxBytes = isImage ? 15 * 1024 * 1024 : 100 * 1024 * 1024;
                if (media.buffer.length > maxBytes) {
                    return sendJson(res, 413, {
                        error: isImage ? 'Фото должно быть не больше 15 МБ' : 'Видео должно быть не больше 100 МБ'
                    });
                }

                const safeName = `${Date.now()}-${crypto.randomBytes(8).toString('hex')}${extension}`;
                fs.writeFileSync(path.join(uploadsDir, safeName), media.buffer);
                const createdAt = new Date();
                const story = {
                    id: `story-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`,
                    authorId: storyAuthor.id,
                    author: storyAuthor.name,
                    avatar: storyAuthor.avatar || '',
                    src: `/assets/uploads/${encodeURIComponent(safeName)}`,
                    mediaType: isImage ? 'image' : 'video',
                    caption: String(fields.caption || '').trim().slice(0, 120),
                    createdAt: createdAt.toISOString(),
                    expiresAt: new Date(createdAt.getTime() + 24 * 60 * 60 * 1000).toISOString()
                };
                const stories = readStories();
                stories.unshift(story);
                saveStories(stories);

                const packet = JSON.stringify({ type: 'story', story });
                wss.clients.forEach((client) => {
                    if (client.readyState === OPEN && client.user && client.user.id !== storyAuthor.id) {
                        client.send(packet);
                    }
                });
                return sendJson(res, 201, story);
            } catch (_error) {
                return sendJson(res, 400, { error: 'Не удалось сохранить историю' });
            }
        });
    }

    if (req.method === 'GET' && url.pathname === '/api/reels') {
        try {
            const reels = JSON.parse(fs.readFileSync(reelsFile, 'utf8'));
            return sendJson(res, 200, reels);
        } catch (_error) {
            return sendJson(res, 500, { error: 'Не удалось загрузить рилсы' });
        }
    }

    if (req.method === 'POST' && url.pathname === '/api/reels') {
        const reelAuthor = requireAuth(req, res);
        if (!reelAuthor) return;
        const contentType = req.headers['content-type'] || '';
        if (!contentType.toLowerCase().startsWith('multipart/form-data')) {
            return sendJson(res, 400, { error: 'Неверный формат запроса' });
        }

        return readRequest(req, 101 * 1024 * 1024, (error, body) => {
            if (error) return sendJson(res, 413, { error: 'Видео слишком большое (максимум 100 МБ)' });
            try {
                const { fields, files } = parseMultipart(body, contentType);
                const video = files.find((file) => file.field === 'video');
                if (!video) return sendJson(res, 400, { error: 'Выберите видеофайл' });
                if (!video.buffer.length) return sendJson(res, 400, { error: 'Выбран пустой видеофайл' });

                const extension = path.extname(video.name).toLowerCase();
                if (!['.mp4', '.webm', '.mov', '.m4v'].includes(extension)) {
                    return sendJson(res, 400, { error: 'Поддерживаются MP4, WebM, MOV и M4V' });
                }
                if (video.buffer.length > 100 * 1024 * 1024) {
                    return sendJson(res, 413, { error: 'Видео слишком большое (максимум 100 МБ)' });
                }

                const safeName = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}${extension}`;
                fs.writeFileSync(path.join(uploadsDir, safeName), video.buffer);

                const reel = {
                    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
                    src: `/assets/uploads/${encodeURIComponent(safeName)}`,
                    title: String(fields.title || 'Новое видео').trim().slice(0, 80) || 'Новое видео',
                    author: reelAuthor.name,
                    createdAt: new Date().toISOString()
                };
                const reels = JSON.parse(fs.readFileSync(reelsFile, 'utf8'));
                reels.unshift(reel);
                fs.writeFileSync(reelsFile, JSON.stringify(reels, null, 2));

                wss.clients.forEach((client) => {
                    if (client.readyState === OPEN) {
                        client.send(JSON.stringify({ type: 'reel', reel }));
                    }
                });
                sendJson(res, 201, reel);
            } catch (_error) {
                sendJson(res, 400, { error: 'Не удалось обработать видео' });
            }
        });
    }

    let requestPath = decodeURIComponent(url.pathname);
    if (requestPath === '/') requestPath = '/index.html';
    const filePath = path.resolve(__dirname, `.${requestPath}`);
    if (!filePath.startsWith(path.resolve(__dirname) + path.sep)) {
        res.writeHead(403);
        return res.end('Forbidden');
    }

    fs.readFile(filePath, (error, data) => {
        if (error) {
            res.writeHead(404);
            return res.end('Not found');
        }
        res.writeHead(200, { 'Content-Type': mimeTypes[path.extname(filePath).toLowerCase()] || 'application/octet-stream' });
        res.end(data);
    });
});

const wss = new WebSocketServer({ server });

wss.on('connection', (ws, req) => {
    const token = parseCookies(req).session;
    const session = token ? sessions.get(token) : null;
    const user = session ? readUsers().find((item) => item.id === session.userId) : null;
    if (!user || user.banned) {
        ws.close(4001, 'Требуется активный аккаунт');
        return;
    }
    ws.user = user;
    try {
        readMessages()
            .filter((message) => message.recipientId === user.id && !message.readAt)
            .forEach((message) => {
                ws.send(JSON.stringify({ type: 'direct-message', message }));
            });
    } catch (error) {
        console.error('Не удалось доставить отложенные личные сообщения:', error);
        ws.close(1011, 'Не удалось загрузить сообщения');
        return;
    }
    ws.on('message', (data) => {
        const text = data.toString().trim();
        if (!text) return;
        const messagePacket = JSON.stringify({
            type: 'chat',
            senderId: ws.user.id,
            sender: ws.user.name,
            text
        });
        wss.clients.forEach((client) => {
            if (client.readyState === OPEN) client.send(messagePacket);
        });
    });
});

const port = Number(process.env.PORT) || 8080;
server.listen(port, () => {
    console.log(`Сайт и WebSocket-сервер запущены на http://localhost:${port}`);
});