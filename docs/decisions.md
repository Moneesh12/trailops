# Decisions

Dependencies outside the allowed list in CLAUDE.md §2.3 (one-line reason each):

- `@vitejs/plugin-react` — required by Vite to compile React JSX/Fast Refresh.
- `@testing-library/user-event` — realistic user interaction in Vitest component tests.
- `typescript-eslint`, `@eslint/js`, `eslint-plugin-react-hooks`, `globals` — required to make eslint understand TypeScript/React.
- `moto[s3,sqs,sns,dynamodb,iam]` extras — moto needs service extras to mock those AWS services.
