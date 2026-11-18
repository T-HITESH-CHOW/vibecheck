/**
 * Request headers used to hand a verified identity from middleware to server
 * components.
 *
 * Kept in their own module with no imports: middleware (edge runtime) writes
 * them and the console layout (node runtime) reads them, and neither should
 * pull the other's dependencies in.
 */
export const USER_ID_HEADER = "x-vc-user-id";
export const USER_EMAIL_HEADER = "x-vc-user-email";
