const express = require('express');
const axios = require('axios');
const cors = require('cors');
const crypto = require('crypto');
const dotenv = require('dotenv');

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

const rawBodySaver = (req, res, buf, encoding) => {
  if (buf && buf.length) {
    req.rawBody = buf.toString(encoding || 'utf8');
  }
};
app.use(cors())
app.use(express.json({ verify: rawBodySaver }));
app.use(express.urlencoded({ extended: true, verify: rawBodySaver }));

const fs = require('fs');
const WORKSPACES_FILE = './workspaces.json';
// Load on startup
let workspacesMap = new Map();
if (fs.existsSync(WORKSPACES_FILE)) {
  const data = JSON.parse(fs.readFileSync(WORKSPACES_FILE, 'utf8'));
  workspacesMap = new Map(Object.entries(data));
}
// Save function (call after any change)
function saveWorkspaces() {
  const obj = Object.fromEntries(workspacesMap);
  fs.writeFileSync(WORKSPACES_FILE, JSON.stringify(obj, null, 2));
}

// const workspacesMap = new Map(); // Map<team_id, {team_id, team_name, access_token, is_internal, connected_at}>
const routesArray = [];
const identityMappingsMap = new Map();
const forwarded_messagesSet = new Set();
const oauthStatesSet = new Set();
let internal_team_id = null;

function verifySlackSignature(req) {
  const timestamp = req.headers['x-slack-request-timestamp'];
  const signature = req.headers['x-slack-signature'];

  if (!timestamp || !signature) {
    return false;
  }

  const now = Math.floor(Date.now() / 1000);
  const requestTime = Number(timestamp);

  if (!Number.isFinite(requestTime) || Math.abs(now - requestTime) > 60 * 5) {
    return false;
  }

  const sigBaseString = `v0:${timestamp}:${req.rawBody || ''}`;

  const hmac = crypto.createHmac('sha256', process.env.SLACK_SIGNING_SECRET || '');
  const expectedSignature = `v0=${hmac.update(sigBaseString).digest('hex')}`;

  const expectedBuffer = Buffer.from(expectedSignature, 'utf8');
  const receivedBuffer = Buffer.from(signature, 'utf8');

  if (expectedBuffer.length !== receivedBuffer.length) {
    return false;
  }

  return crypto.timingSafeEqual(expectedBuffer, receivedBuffer);
}

async function handleIncomingMessage(source_team_id, source_channel, source_user, text, ts) {
  const matchingRoutes = routesArray.filter(
    (route) =>
      route.source_team_id === source_team_id &&
      route.source_channel_id === source_channel &&
      (route.direction === 'inbound' || route.direction === 'bidirectional')
  );

  if (!matchingRoutes.length) {
    return;
  }

  const sourceWorkspace = workspacesMap.get(source_team_id);
  const sourceTeamName = sourceWorkspace?.team_name || source_team_id;

  await Promise.all(
    matchingRoutes.map(async (route) => {
      const destWorkspace = workspacesMap.get(route.dest_team_id);
      const accessToken = destWorkspace?.access_token;
      const destinationChannel = route.dest_channel_id;

      if (!destWorkspace || !accessToken) {
        console.error('Destination workspace missing or not connected', route.dest_team_id);
        return;
      }

      const prefix = source_user ? `${sourceTeamName} | ${source_user}` : `${sourceTeamName}`;
      const formattedText = `${prefix}: ${text || ''}`;

      try {
        await axios.post(
          'https://slack.com/api/chat.postMessage',
          { channel: destinationChannel, text: formattedText },
          { headers: { Authorization: `Bearer ${accessToken}` } }
        );

        forwarded_messagesSet.add(ts);
        console.log(
          `Forwarded message from ${source_team_id}:${source_channel} to ${route.dest_team_id}:${destinationChannel}`
        );
      } catch (err) {
        console.error('Failed to forward message', {
          route_id: route.route_id,
          error: err.response?.data || err.message,
        });
      }
    })
  );
}

async function handleOutgoingMessage(source_team_id, source_channel, source_user, text, ts) {
  if (source_team_id !== internal_team_id) {
    return;
  }

  const matchingRoutes = routesArray.filter(
    (route) =>
      route.source_team_id === internal_team_id &&
      route.source_channel_id === source_channel &&
      (route.direction === 'outbound' || route.direction === 'bidirectional')
  );

  if (!matchingRoutes.length) {
    return;
  }

  await Promise.all(
    matchingRoutes.map(async (route) => {
      const destWorkspace = workspacesMap.get(route.dest_team_id);
      const accessToken = destWorkspace?.access_token;
      const destinationChannel = route.dest_channel_id;

      if (!destWorkspace || !accessToken) {
        console.error('Destination workspace missing or not connected', route.dest_team_id);
        return;
      }

      const mappingKey = `${source_user}:${route.dest_team_id}`;
      const mappedIdentity = identityMappingsMap.get(mappingKey) || source_user;
      const formattedText = `${mappedIdentity}: ${text || ''}`;

      try {
        await axios.post(
          'https://slack.com/api/chat.postMessage',
          { channel: destinationChannel, text: formattedText },
          { headers: { Authorization: `Bearer ${accessToken}` } }
        );

        forwarded_messagesSet.add(ts);
        console.log(
          `Forwarded outbound message from ${source_team_id}:${source_channel} to ${route.dest_team_id}:${destinationChannel}`
        );
      } catch (err) {
        console.error('Failed to forward outbound message', {
          route_id: route.route_id,
          error: err.response?.data || err.message,
        });
      }
    })
  );
}

app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

// app.get('/auth/slack', (req, res) => {
//   const state = crypto.randomBytes(16).toString('hex');
//   oauthStatesSet.add(state);

//   const authorizeUrl = new URL('https://slack.com/oauth/v2/authorize');
//   authorizeUrl.searchParams.set('client_id', process.env.SLACK_CLIENT_ID);
//   authorizeUrl.searchParams.set('redirect_uri', process.env.REDIRECT_URI);
//   authorizeUrl.searchParams.set(
//     'scope',
//     'chat:write,channels:read,groups:read,team:read,im:history,message.channels'
//   );
//   authorizeUrl.searchParams.set('state', state);

//   console.log(`Redirecting to Slack OAuth: ${authorizeUrl.toString()}`);
//   res.redirect(authorizeUrl.toString());
// });

app.get('/slack/oauth/callback', async (req, res) => {
  const { code, state, error } = req.query;
  console.log('req.query:', req.query);
  console.log('oauthStatesSet:', oauthStatesSet)

  if (error) {
    console.error(`Slack OAuth returned error: ${error}`);
    return res.status(400).json({ error });
  }

  // if (!state || !oauthStatesSet.has(state)) {
  //   console.error('Slack OAuth state mismatch or missing.');
  //   return res.status(400).json({ error: 'Invalid state' });
  // }

  oauthStatesSet.delete(state);

  if (!code) {
    console.error('Slack OAuth missing code parameter.');
    return res.status(400).json({ error: 'Missing code' });
  }

  try {
    const body = new URLSearchParams({
      client_id: process.env.SLACK_CLIENT_ID,
      client_secret: process.env.SLACK_CLIENT_SECRET,
      code,
      // redirect_uri removed - not needed for externally-initiated OAuth
    });

    const response = await axios.post('https://slack.com/api/oauth.v2.access', body.toString(), {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    });

    const { ok, team, authed_user } = response.data;
    const access_token = authed_user?.access_token;  // User token (no bot token available)

    if (!ok || !access_token || !team?.id) {
      console.error('Slack OAuth exchange failed.', response.data);
      return res.redirect('http://localhost:5173/dashboard?status=error');
    }

    workspacesMap.set(team.id, {
      team_id: team.id,
      team_name: team.name,
      access_token,  // User token (xoxp-) for user-level actions
      is_internal: false,
      connected_at: new Date().toISOString(),
      authed_user_id: authed_user?.id,
    });

    saveWorkspaces();  // Save AFTER adding to the map

    console.log(`Slack workspace connected: ${team.name} (${team.id})`);
    return res.redirect(`http://localhost:5173/dashboard?status=success&team_id=${encodeURIComponent(team.id)}`);
  } catch (err) {
    console.error('Slack OAuth exchange encountered an error.', err.response?.data || err.message);
    return res.redirect('http://localhost:5173/dashboard?status=error');
  }
});

app.get('/api/workspaces', (req, res) => {
  try {
    const workspaces = Array.from(workspacesMap.values()).map(
      ({ team_id, team_name, is_internal, connected_at }) => ({
        team_id,
        team_name,
        is_internal: Boolean(is_internal),
        connected_at,
      })
    );

    return res.json(workspaces);
  } catch (err) {
    console.error('Failed to list workspaces.', err);
    return res.status(500).json({ error: 'Failed to fetch workspaces' });
  }
});

app.post('/api/workspaces/:team_id/mark-internal', (req, res) => {
  const { team_id } = req.params;
  const workspace = workspacesMap.get(team_id);

  if (!workspace) {
    return res.status(404).json({ error: 'Workspace not found' });
  }

  workspace.is_internal = true;
  internal_team_id = team_id;
  workspacesMap.set(team_id, workspace);

  console.log(`Workspace marked as internal: ${team_id}`);

  const { access_token, ...safeWorkspace } = workspace;
  return res.status(200).json(safeWorkspace);
});

app.get('/api/workspaces/:team_id/channels', async (req, res) => {
  const { team_id } = req.params;
  const workspace = workspacesMap.get(team_id);

  if (!workspace) {
    return res.status(404).json({ error: 'Workspace not found' });
  }

  const access_token = workspace.access_token;

  let cursor;
  const channels = [];

  try {
    do {
      const response = await axios.get('https://slack.com/api/conversations.list', {
        headers: { Authorization: `Bearer ${access_token}` },
        params: {
          limit: 100,
          exclude_archived: true,
          cursor,
        },
      });

      const data = response.data;

      if (!data.ok) {
        throw new Error(data.error || 'Slack API returned an error');
      }

      const fetchedChannels = (data.channels || []).map((channel) => ({
        id: channel.id,
        name: channel.name,
        is_private: Boolean(channel.is_private),
        created: channel.created,
        creator: channel.creator,
      }));

      channels.push(...fetchedChannels);
      cursor = data.response_metadata?.next_cursor;
    } while (cursor);

    return res.json(channels);
  } catch (err) {
    console.error('Failed to list channels for workspace', team_id, err.response?.data || err.message);
    return res.status(500).json({ error: 'Failed to fetch channels' });
  }
});

app.post('/api/routes', (req, res) => {
  const {
    source_team_id,
    source_channel_id,
    dest_team_id,
    dest_channel_id,
    direction,
    name,
  } = req.body || {};

  const validDirections = new Set(['inbound', 'outbound', 'bidirectional']);

  if (!source_team_id || !dest_team_id) {
    return res.status(400).json({ error: 'Both source_team_id and dest_team_id are required' });
  }

  if (!workspacesMap.has(source_team_id) || !workspacesMap.has(dest_team_id)) {
    return res.status(400).json({ error: 'Both workspaces must be connected' });
  }

  if (!source_channel_id || !dest_channel_id) {
    return res.status(400).json({ error: 'Both source_channel_id and dest_channel_id are required' });
  }

  if (!validDirections.has(direction)) {
    return res.status(400).json({ error: 'Invalid direction' });
  }

  const route_id = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(8).toString('hex');

  const route = {
    route_id,
    source_team_id,
    source_channel_id,
    dest_team_id,
    dest_channel_id,
    direction,
    name,
    created_at: new Date().toISOString(),
    enabled: true,
  };

  routesArray.push(route);

  console.log(
    `Route created: ${route_id} (${source_team_id}:${source_channel_id} -> ${dest_team_id}:${dest_channel_id}, ${direction})`
  );

  return res.status(201).json(route);
});

app.post('/api/identity-mappings', (req, res) => {
  const {
    internal_user_id,
    internal_username,
    client_team_id,
    client_user_id,
    client_username,
  } = req.body || {};

  if (!internal_user_id || !internal_username || !client_team_id || !client_user_id || !client_username) {
    return res.status(400).json({ error: 'All fields are required' });
  }

  const key = `${internal_user_id}:${client_team_id}`;
  const mapping = {
    key,
    internal_user_id,
    internal_username,
    client_team_id,
    client_user_id,
    client_username,
    created_at: new Date().toISOString(),
  };

  identityMappingsMap.set(key, mapping);

  return res.status(201).json(mapping);
});

app.get('/api/identity-mappings', (req, res) => {
  try {
    const mappings = Array.from(identityMappingsMap.values()).map((mapping) => {
      const internalWorkspace = workspacesMap.get(internal_team_id);
      const clientWorkspace = workspacesMap.get(mapping.client_team_id);

      return {
        ...mapping,
        internal_team_name: internalWorkspace?.team_name,
        client_team_name: clientWorkspace?.team_name,
      };
    });

    return res.json(mappings);
  } catch (err) {
    console.error('Failed to list identity mappings.', err);
    return res.status(500).json({ error: 'Failed to fetch identity mappings' });
  }
});

app.delete('/api/identity-mappings/:key', (req, res) => {
  const { key } = req.params;

  if (!identityMappingsMap.has(key)) {
    return res.status(404).json({ error: 'Mapping not found' });
  }

  identityMappingsMap.delete(key);
  console.log(`Identity mapping deleted: ${key}`);
  return res.status(200).json({ message: 'Mapping deleted' });
});

app.get('/api/routes', (req, res) => {
  try {
    const sorted = [...routesArray].sort(
      (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime()
    );

    const routesWithNames = sorted.map((route) => {
      const sourceWorkspace = workspacesMap.get(route.source_team_id);
      const destWorkspace = workspacesMap.get(route.dest_team_id);

      return {
        ...route,
        source_team_name: sourceWorkspace?.team_name,
        dest_team_name: destWorkspace?.team_name,
      };
    });

    return res.json(routesWithNames);
  } catch (err) {
    console.error('Failed to list routes.', err);
    return res.status(500).json({ error: 'Failed to fetch routes' });
  }
});

app.delete('/api/routes/:route_id', (req, res) => {
  const { route_id } = req.params;
  const idx = routesArray.findIndex((route) => route.route_id === route_id);

  if (idx === -1) {
    return res.status(404).json({ error: 'Route not found' });
  }

  routesArray.splice(idx, 1);
  console.log(`Route deleted: ${route_id}`);
  return res.status(200).json({ message: 'Route deleted' });
});

app.post('/slack/events', (req, res) => {
  if (!verifySlackSignature(req)) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const body = req.body || {};

  if (body.type === 'url_verification') {
    return res.status(200).json({ challenge: body.challenge });
  }

  if (body.type !== 'event_callback') {
    return res.status(200).send();
  }

  const event = body.event || {};
  const { subtype, type, channel, user, text, ts, thread_ts } = event;
  const team_id = event.team || body.team_id;

  if (subtype === 'bot_message' || subtype === 'message_changed' || subtype) {
    return res.status(200).send();
  }

  if (type !== 'message' || !user || !ts) {
    return res.status(200).send();
  }

  if (forwarded_messagesSet.has(ts)) {
    return res.status(200).send();
  }

  forwarded_messagesSet.add(ts);

  if (team_id && team_id === internal_team_id) {
    handleOutgoingMessage(team_id, channel, user, text, ts);
  } else {
    handleIncomingMessage(team_id, channel, user, text, ts);
  }

  return res.status(200).send();
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
