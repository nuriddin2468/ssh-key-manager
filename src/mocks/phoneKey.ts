// The mock phones' SSH keys, shared by the Nearby and server keys mocks.

export const PHONE_KEY =
  'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBG5UkNGj+AKNaf1uJGD3gkKZtbiE8z351Z/68UZ5AivZAs/Ljeyfbcx6ahrRs8lqSAR0hKErjdCcorQ7pg34Vto=';
export const PHONE_FINGERPRINT = 'SHA256:1AknmnB355dvpFBt6YxCSatzX+YzRyCwMqx8rl1TWUw';
export const LOST_PHONE_KEY =
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6FJH1W';
export const LOST_PHONE_FINGERPRINT = 'SHA256:Lq7nWzVx2Rb8Tc4Hd1Fs6Jk9Mp3Yg5Ue0Ai7Oo2Kl8Q';

/** What the Nearby mock does once a phone key went on a server here. */
export const phoneKeyInstalled = { listener: (_device: string, _compared: boolean) => {} };
