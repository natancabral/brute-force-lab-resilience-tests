package scenario

// Credential is a built-in, clearly fake test login used by the
// credential-stuffing and login-flood scenarios. These are NOT real-world
// leaked credentials — they are made-up test-only values intended to be
// seeded (or simply attempted) against the user's own local test instance.
type Credential struct {
	Email    string
	Password string
	Valid    bool // whether this credential is expected to succeed, for scenarios that seed a test user
}

// TestCredentials is a small, fixed list of fake test credentials. The
// first entry is the one scenarios may try to register/seed as a valid
// test user; the rest are deliberately wrong passwords/emails used to
// trigger failed-login counters, lockout and rate limiting.
var TestCredentials = []Credential{
	{Email: "restest-user1@example.test", Password: "CorrectTestPass123!", Valid: true},
	{Email: "restest-user1@example.test", Password: "WrongPass1!", Valid: false},
	{Email: "restest-user1@example.test", Password: "WrongPass2!", Valid: false},
	{Email: "restest-user1@example.test", Password: "WrongPass3!", Valid: false},
	{Email: "restest-user2@example.test", Password: "WrongPass4!", Valid: false},
	{Email: "restest-nonexistent@example.test", Password: "WhateverPass5!", Valid: false},
	{Email: "restest-user1@example.test", Password: "WrongPass6!", Valid: false},
	{Email: "restest-user1@example.test", Password: "WrongPass7!", Valid: false},
}
