import { useState } from "react";

export default function App() {
  const [email, setEmail] = useState("");
  localStorage.setItem("email", email);
  return <input value={email} onChange={(e) => setEmail(e.target.value)} />;
}
