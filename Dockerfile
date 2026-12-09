# Production runtime image for the Node attestation microservice
FROM node:22-alpine

WORKDIR /app
ENV NODE_ENV=production

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

# Copy only production runtime modules (never sim/, tests/, or test_*.js)
COPY index.js pow_verifier.js runtime_integrity.js hardware_consistency.js kinematics.js pow_client.js pow_inline.js ./
COPY attestation/ ./attestation/
COPY compiler/ ./compiler/
COPY client/ ./client/
COPY pow/ ./pow/
COPY bin/ ./bin/

RUN chown -R node:node /app
USER node

EXPOSE 3100

CMD ["node", "bin/prod-server.js"]
