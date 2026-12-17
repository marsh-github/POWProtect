package pow

func Verify(challenge Challenge, nonce uint64) (bool, error) {
	if err := validateChallenge(challenge); err != nil {
		return false, invalidChallengeError(err)
	}
	return hasLeadingZeroBits(hashNonce(challenge, nonce), challenge.Difficulty), nil
}
