import { redirect } from "next/navigation";

/** /signup is the name used in older links; registration lives at /register. */
export default function SignupAlias() {
  redirect("/register");
}
