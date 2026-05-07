module.exports = {
  apps: [
    {
      name: 'popcornai-analytics',
      script: 'src/server.mjs',
      env: {
        NODE_ENV: 'production',
        PORT: 8789,
      },
    },
  ],
}
