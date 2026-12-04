#pragma once
// Broker names the pty tests configure (TEST_EARLY in test_pty.cpp), so they never touch an app's real pipe names.
#define PTY_TEST_PIPE_PREFIX "\\\\.\\pipe\\zc-pty-test-"
#define PTY_TEST_PIPE_PREFIX_W L"\\\\.\\pipe\\zc-pty-test-"
#define PTY_TEST_FLAG "--zc-test-pty-broker"
#define PTY_TEST_FLAG_W L"--zc-test-pty-broker"
