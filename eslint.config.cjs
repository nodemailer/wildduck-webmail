'use strict';

const js = require('@eslint/js');
const nodemailer = require('eslint-config-nodemailer');
const prettier = require('eslint-config-prettier');
const globals = require('globals');

module.exports = [
    js.configs.recommended,
    {
        files: ['**/*.js'],
        languageOptions: {
            ecmaVersion: 2020,
            sourceType: 'commonjs',
            globals: {
                ...globals.node,
                ...nodemailer.globals
            }
        },
        rules: {
            ...nodemailer.rules,
            ...prettier.rules,
            'no-await-in-loop': 'off',
            'require-atomic-updates': 'off',
            'no-prototype-builtins': 'off'
        }
    }
];
