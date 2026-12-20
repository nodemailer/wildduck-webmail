'use strict';

const config = require('wild-config');
const log = require('npmlog');
const { createClient } = require('redis');

module.exports.connect = async () => {
    const { RedisStore } = await import('connect-redis');
    const client = createClient({ url: config.dbs.redis });
    client.on('error', err => log.error('Redis', err));
    await client.connect();
    module.exports.sessionStore = new RedisStore({ client });
};
