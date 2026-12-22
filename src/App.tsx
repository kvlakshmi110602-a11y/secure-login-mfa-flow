import React from "react";
import LoginFlow from "./components/LoginFlow";

export default function App() {
  return (
    <main>
      <h1>Secure Login &amp; MFA Flow</h1>
      <p>Sample-data sign-in with lockout, MFA challenge, recovery codes and session timeouts. No real accounts.</p>
      <LoginFlow />
    </main>
  );
}
