package net.pp3345.ykdroid.yubikey;

/** Thrown when a challenge is missing or outside the supported size range. */
public class InvalidChallengeException extends YubiKeyException {
	public InvalidChallengeException() {
		super("Challenge must contain 1 to 64 bytes");
	}
}
