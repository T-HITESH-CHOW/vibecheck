class Runner {
  void go(String cmd, String id, java.sql.Statement st) throws Exception {
    Runtime.getRuntime().exec(cmd);
    st.execute("select * from users where id = " + id);
  }
}
