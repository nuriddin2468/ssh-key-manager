// The mock phones' SSH keys, shared by the Nearby and server keys mocks.

export const PHONE_KEY =
  'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBG5UkNGj+AKNaf1uJGD3gkKZtbiE8z351Z/68UZ5AivZAs/Ljeyfbcx6ahrRs8lqSAR0hKErjdCcorQ7pg34Vto=';
export const PHONE_FINGERPRINT = 'SHA256:1AknmnB355dvpFBt6YxCSatzX+YzRyCwMqx8rl1TWUw';

/** What the Nearby mock does once a phone key went on a server here. */
export const phoneKeyInstalled = { listener: (_device: string, _compared: boolean) => {} };
