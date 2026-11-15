import { redirect } from "next/navigation";

/** /workspace is an alias for the authenticated console; middleware gates it. */
export default function WorkspaceAlias() {
  redirect("/app");
}
