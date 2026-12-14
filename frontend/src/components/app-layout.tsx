import { useQuery } from "@tanstack/react-query"
import {
  Archive,
  ChevronsUpDown,
  FileBadge,
  Globe,
  History,
  Info,
  LayoutDashboard,
  LifeBuoy,
  LogOut,
  Monitor,
  Moon,
  Puzzle,
  Server,
  Settings,
  Sun,
  UserRound,
  Users,
} from "lucide-react"
import { useTheme } from "next-themes"
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router"

import { Logo } from "@/components/logo"
import { Avatar, AvatarFallback } from "@/components/ui/avatar"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Separator } from "@/components/ui/separator"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarRail,
  SidebarTrigger,
} from "@/components/ui/sidebar"
import { useLogout, useMe, useSetupStatus } from "@/hooks/use-auth"
import { copyrightLine } from "@/lib/about"
import { api } from "@/lib/api"
import { initials } from "@/lib/format"
import type { Overview } from "@/lib/types"

const MAIN_NAV = [
  { to: "/", label: "Übersicht", icon: LayoutDashboard },
  { to: "/zertifikate", label: "Zertifikate", icon: FileBadge },
  { to: "/protokoll", label: "Protokoll", icon: History },
]

const ADMIN_NAV = [
  { to: "/ziele", label: "Ziele", icon: Server },
  { to: "/dns", label: "DNS-Zugänge", icon: Globe },
  { to: "/einstellungen", label: "Einstellungen", icon: Settings },
  { to: "/benutzer", label: "Benutzer", icon: Users, adminOnly: true },
  { to: "/sicherung", label: "Sicherung", icon: Archive, adminOnly: true },
  { to: "/module", label: "Module", icon: Puzzle },
]

const HELP_NAV = [{ to: "/hilfe", label: "Hilfe", icon: LifeBuoy }]

const TITLES: Record<string, string> = Object.fromEntries(
  [
    ...MAIN_NAV,
    ...ADMIN_NAV,
    ...HELP_NAV,
    { to: "/konto", label: "Mein Konto" },
    { to: "/ueber", label: "Über CertPilot" },
  ].map((n) => [n.to, n.label]),
)

function titleFor(pathname: string): string {
  if (TITLES[pathname]) return TITLES[pathname]
  const first = `/${pathname.split("/")[1]}`
  if (first === "/zuweisungen") return "Zuweisung"
  return TITLES[first] ?? ""
}

/** Übersicht (für die Hinweiszahlen in der Navigation). */
export function useOverview() {
  return useQuery({ queryKey: ["overview"], queryFn: () => api.get<Overview>("/overview"), refetchInterval: 60_000 })
}

type NavItem = { to: string; label: string; icon: typeof LayoutDashboard; adminOnly?: boolean }

function NavGroup({ label, items }: { label: string; items: NavItem[] }) {
  const location = useLocation()
  const { data: me } = useMe()
  const overview = useOverview()
  const problems =
    overview.data?.certificates.filter((c) => c.last_error || (c.current?.days_left ?? 99) <= 14).length ?? 0
  const failed = overview.data?.assignments.failed ?? 0
  return (
    <SidebarGroup>
      <SidebarGroupLabel>{label}</SidebarGroupLabel>
      <SidebarMenu>
        {items.filter((item) => !item.adminOnly || me?.role === "admin").map((item) => (
          <SidebarMenuItem key={item.to}>
            <SidebarMenuButton
              asChild
              tooltip={item.label}
              isActive={item.to === "/" ? location.pathname === "/" : location.pathname.startsWith(item.to)}
            >
              <NavLink to={item.to}>
                <item.icon />
                <span>{item.label}</span>
              </NavLink>
            </SidebarMenuButton>
            {item.to === "/zertifikate" && problems + failed > 0 && (
              <SidebarMenuBadge
                className="bg-destructive/15 text-destructive"
                title="Zertifikate mit Fehler oder kurz vor Ablauf, fehlgeschlagene Verteilungen"
              >
                {problems + failed}
              </SidebarMenuBadge>
            )}
          </SidebarMenuItem>
        ))}
      </SidebarMenu>
    </SidebarGroup>
  )
}

function UserMenu() {
  const { data: me } = useMe()
  const logout = useLogout()
  const navigate = useNavigate()
  const { theme, setTheme } = useTheme()
  if (!me) return null

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <SidebarMenuButton size="lg" className="data-[state=open]:bg-sidebar-accent">
          <Avatar className="size-8 rounded-lg">
            <AvatarFallback className="rounded-lg bg-primary/15 text-primary font-medium">
              {initials(me.display_name || me.username)}
            </AvatarFallback>
          </Avatar>
          <div className="grid flex-1 text-left text-sm leading-tight">
            <span className="truncate font-medium">{me.display_name || me.username}</span>
            <span className="truncate text-xs text-muted-foreground">{me.role_label}</span>
          </div>
          <ChevronsUpDown className="ml-auto size-4" />
        </SidebarMenuButton>
      </DropdownMenuTrigger>
      <DropdownMenuContent side="top" align="start" className="w-(--radix-dropdown-menu-trigger-width) min-w-56">
        <DropdownMenuLabel className="font-normal">
          <div className="text-sm font-medium">{me.display_name || me.username}</div>
          <div className="text-xs text-muted-foreground">@{me.username}</div>
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        <DropdownMenuItem asChild>
          <Link to="/konto">
            <UserRound /> Mein Konto
          </Link>
        </DropdownMenuItem>
        <DropdownMenuItem asChild>
          <Link to="/ueber">
            <Info /> Über CertPilot
          </Link>
        </DropdownMenuItem>
        <DropdownMenuSub>
          <DropdownMenuSubTrigger>
            <Sun className="dark:hidden" />
            <Moon className="hidden dark:block" />
            Darstellung
          </DropdownMenuSubTrigger>
          <DropdownMenuSubContent>
            <DropdownMenuRadioGroup value={theme} onValueChange={setTheme}>
              <DropdownMenuRadioItem value="light">
                <Sun /> Hell
              </DropdownMenuRadioItem>
              <DropdownMenuRadioItem value="dark">
                <Moon /> Dunkel
              </DropdownMenuRadioItem>
              <DropdownMenuRadioItem value="system">
                <Monitor /> System
              </DropdownMenuRadioItem>
            </DropdownMenuRadioGroup>
          </DropdownMenuSubContent>
        </DropdownMenuSub>
        <DropdownMenuSeparator />
        <DropdownMenuItem onClick={() => logout.mutate(undefined, { onSettled: () => navigate("/login") })}>
          <LogOut /> Abmelden
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

export function AppLayout() {
  const setup = useSetupStatus()
  const location = useLocation()

  return (
    <SidebarProvider>
      <Sidebar collapsible="icon">
        <SidebarHeader>
          <Link to="/" className="flex h-12 items-center px-2 group-data-[collapsible=icon]:px-0">
            <Logo className="group-data-[collapsible=icon]:[&>span]:hidden" />
          </Link>
        </SidebarHeader>
        <SidebarContent>
          <NavGroup label="Übersicht" items={MAIN_NAV} />
          <NavGroup label="Verwaltung" items={ADMIN_NAV} />
          <NavGroup label="Unterstützung" items={HELP_NAV} />
        </SidebarContent>
        <SidebarFooter>
          <SidebarMenu>
            <SidebarMenuItem>
              <UserMenu />
            </SidebarMenuItem>
          </SidebarMenu>
          <Link
            to="/ueber"
            className="grid px-2 text-[11px] leading-snug text-muted-foreground hover:text-foreground group-data-[collapsible=icon]:hidden"
            title="Über CertPilot"
          >
            <span>CertPilot {setup.data?.version}</span>
            <span className="truncate">{copyrightLine()}</span>
          </Link>
        </SidebarFooter>
        <SidebarRail />
      </Sidebar>
      <SidebarInset className="min-w-0">
        <header className="sticky top-0 z-10 flex h-14 shrink-0 items-center gap-2 border-b bg-background/80 px-4 backdrop-blur">
          <SidebarTrigger className="-ml-1" />
          <Separator orientation="vertical" className="mr-2 data-[orientation=vertical]:h-4" />
          <h1 className="text-sm font-medium">{titleFor(location.pathname)}</h1>
        </header>
        <main className="min-w-0 flex-1 p-4 md:p-6 lg:p-8">
          <div className="mx-auto w-full max-w-6xl">
            <Outlet />
          </div>
        </main>
      </SidebarInset>
    </SidebarProvider>
  )
}
