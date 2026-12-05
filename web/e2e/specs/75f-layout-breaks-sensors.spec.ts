import { layoutRoutes } from '../helpers/layout-breaks'

/**
 * Layout breaks on /sensors and its sensor drawer: every tab of the drawer,
 * each folded section opened (walkLayer), at 390 and 1440 px (owner report
 * 2026-12-03: the Tool settings tab cut a row's "Override" button). Apart
 * from 75a so a change to the sensors area selects it.
 */
layoutRoutes('Layout breaks: sensors', { tag: ['@sensors', '@phone', '@shell'] }, ['/sensors'])
