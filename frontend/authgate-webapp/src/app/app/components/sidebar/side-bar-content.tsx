import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { HiAdjustmentsHorizontal, HiArrowPath, HiChartBar, HiFolder, HiHome, HiKey, HiShieldExclamation, HiUser, HiVariable } from "react-icons/hi2";
import { SCREENSHOT_MODE } from "@/constants";
export function SideBarContent({
  onNavigateMobile
}: {
  onNavigateMobile: () => void;
}) {
  const path = usePathname();
  const router = useRouter();
  const [width, setWidth] = useState<number>(window.innerWidth);
  const [categories, setCategories] = useState([...(SCREENSHOT_MODE ? [{
    icon: HiHome,
    expanded: false,
    items: [{
      name: "Home",
      link: "/app/admin/home"
    }]
  }] : []), {
    icon: HiUser,
    expanded: false,
    items: [{
      name: "Users",
      link: "/app/admin/users"
    }, {
      name: "Sessions",
      link: "/app/admin/sessions"
    }]
  }, {
    icon: HiKey,
    expanded: false,
    items: [{
      name: "Licenses",
      link: "/app/admin/licenses"
    }, {
      name: "License Types",
      link: "/app/admin/license-types"
    }, {
      name: "Subscriptions",
      link: "/app/admin/subscriptions"
    }, {
      name: "Tokens",
      link: "/app/admin/tokens"
    }, {
      name: "Resellers",
      link: "/app/admin/resellers"
    }, {
      name: "Seller Settings",
      link: "/app/admin/seller-settings"
    }]
  }, {
    icon: HiFolder,
    expanded: false,
    items: [{
      name: "Files",
      link: "/app/admin/files"
    }]
  }, {
    icon: HiVariable,
    expanded: false,
    items: [{
      name: "Variables",
      link: "/app/admin/variables"
    }]
  }, {
    icon: HiShieldExclamation,
    expanded: false,
    items: [{
      name: "Bans",
      link: "/app/admin/bans"
    }, {
      name: "Whitelists",
      link: "/app/admin/whitelists"
    }]
  }, {
    icon: HiChartBar,
    expanded: false,
    items: [{
      name: "Analytics",
      link: "/app/admin/analytics"
    }, {
      name: "Logs",
      link: "/app/admin/logs"
    }, {
      name: "Audit Logs",
      link: "/app/admin/audit-logs"
    }]
  }, {
    icon: HiArrowPath,
    expanded: false,
    items: [{
      name: "Update & Loader",
      link: "/app/admin/update-loader"
    }, {
      name: "Discord Bot",
      link: "/app/admin/discord-bot"
    }]
  }, {
    icon: HiAdjustmentsHorizontal,
    expanded: false,
    items: [{
      name: "Settings",
      link: "/app/admin/settings"
    }, {
      name: "API",
      link: "/app/admin/api"
    }, {
      name: "Webhooks",
      link: "/app/admin/webhooks"
    }, {
      name: "Chats",
      link: "/app/admin/chats"
    }]
  }]);
  function handleWindowSizeChange() {
    setWidth(window.innerWidth);
  }
  useEffect(() => {
    window.addEventListener("resize", handleWindowSizeChange);
    return () => {
      window.removeEventListener("resize", handleWindowSizeChange);
    };
  }, []);
  const isMobile = width < 768;
  function shouldHighlightCategory(index: number) {
    const isDesktop = !isMobile;
    return path.startsWith(categories[index].items[0].link) && (isDesktop || categories[index].items.length === 1);
  }
  function handleSelectItem(categoryIndex: number, itemIndex: number, viaCategory: boolean) {
    if (itemIndex === 0) {
      if (!isMobile) {
        collapseCategories();
      }
      if (categories[categoryIndex].items.length > 1) {
        setCategoryExpanded(categoryIndex, !categories[categoryIndex].expanded);
        if (isMobile && viaCategory) {
          return;
        }
      }
    }
    router.push(categories[categoryIndex].items[itemIndex].link);
    if (isMobile) {
      onNavigateMobile();
      collapseCategories();
      setCategoryExpanded(categoryIndex, true);
    }
  }
  function setCategoryExpanded(categoryIndex: number, expanded: boolean) {
    setCategories(prevCategories => {
      return prevCategories.map((category, index) => {
        if (index === categoryIndex) {
          return {
            ...category,
            expanded: expanded
          };
        }
        return category;
      });
    });
  }
  function collapseCategories() {
    for (var i = 0; i < categories.length; i++) {
      setCategoryExpanded(i, false);
    }
  }
  return <div id="sidebar-contents" className="flex flex-col overflow-auto md:pt-4">
      <ul>
        {categories.map((category, index) => <li key={index} id="navigation-list-item" className="relative flex list-none flex-wrap font-medium">
            <div id="navigation-category-item-wrapper" className="w-full px-2">
              <div id="navigation-category-item-inner" className={"flex cursor-pointer flex-nowrap items-center rounded-md hover:bg-primary-color/10 " + (shouldHighlightCategory(index) && "bg-primary-color/15")}>
                <Link href={category.items[0].link} className={"relative flex grow items-center gap-3 pl-3 pr-1 " + (shouldHighlightCategory(index) && "before:absolute before:-left-2 before:bottom-0 before:top-0 before:w-[0.2rem] before:rounded-r-3xl before:bg-primary-color before:content-['']")} onClick={e => {
              e.preventDefault();
              handleSelectItem(index, 0, true);
            }}>
                  <category.icon className={"h-5 w-5 text-[rgb(var(--rage-muted))] " + ((path.startsWith(category.items[0].link) || category.expanded) && "!text-primary-color")} />
                  <span className={"my-2 md:my-1 md:text-sm " + (shouldHighlightCategory(index) && "text-primary-color")}>
                    {category.items[0].name}
                  </span>
                </Link>
              </div>
            </div>
            <div className="basis-full">
              {category.items.length > 1 && category.expanded && <div id="secondary-navigation-collapsible" className="mb-1 w-full">
                  <ul className="list-none">
                    {category.items.map((item, itemIndex) => {
                if (isMobile || itemIndex > 0) {
                  return <li key={itemIndex} className="relative flex flex-wrap">
                            <div className="w-full px-2">
                              <div className={"relative flex cursor-pointer flex-nowrap items-center rounded-md text-[rgb(var(--rage-muted))] hover:bg-primary-color/10 " + (path === item.link && "bg-primary-color/15")}>
                                <Link href={item.link} className={"flex grow items-center pl-11 pr-1 " + (path.startsWith(item.link) && "before:absolute before:-left-2 before:bottom-0 before:top-0 before:w-[0.2rem] before:rounded-r-3xl before:bg-primary-color before:content-['']")} onClick={e => {
                          e.preventDefault();
                          handleSelectItem(index, itemIndex, false);
                        }}>
                                  <span className={"my-1 md:text-sm " + (path.startsWith(item.link) && "!text-primary-color")}>
                                    {item.name}
                                  </span>
                                </Link>
                              </div>
                            </div>
                          </li>;
                }
              })}
                  </ul>
                </div>}
            </div>
          </li>)}
      </ul>
    </div>;
}
